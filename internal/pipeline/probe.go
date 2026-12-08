package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// Probe outcomes besides the report key and its "no-" form.
const (
	OutcomeMalformed    = "malformed"
	OutcomeError        = "error"
	OutcomeTurnLimit    = "turn-limit"
	OutcomeStopped      = "stopped"
	OutcomeObservations = "observations"
	OutcomeRefused      = "refused"
	OutcomeSkipped      = "skipped"
)

// Fallbacks the record names when a retry still broke a soft rule.
const (
	FallbackSummary = "summary-fallback"
	FallbackEdge    = "edge-fallback"
	FallbackFocus   = "focus-fallback"
	FallbackAdvice  = "advice-fallback"
)

// probeSpec is one probe to run.
type probeSpec struct {
	kind       string
	slice      string
	focus      string
	hypothesis string
	finding    string
	pass       int
	prompt     string
	report     report
	// soft adds problems that are retried once, then left to the stage; softName is its fallback's name.
	soft     func(value any) []string
	softName string
}

// probeResult is how a probe ended.
type probeResult struct {
	probe        string
	outcome      string
	value        any
	observations []Observation
	// fallback is set when the retry still broke a summary rule; the stage fixes the items.
	fallback bool
}

func sha(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// UserError is a failure whose text names no source and may be shown to people.
type UserError struct{ Msg string }

func (e UserError) Error() string { return e.Msg }

// runProbe runs one model conversation with the read-only tools until its report tool is called.
func (e *Engine) runProbe(ctx context.Context, st *State, spec probeSpec) (probeResult, error) {
	if e.BeforeProbe != nil {
		if err := e.BeforeProbe(); errors.Is(err, ErrSkipProbe) {
			e.Log.WithField("probe_kind", spec.kind).Info("probe skipped")
			return probeResult{outcome: OutcomeSkipped}, e.append("probe.skipped", map[string]any{"kind": spec.kind, "reason": "cost-cap"})
		} else if err != nil {
			return probeResult{}, err
		}
	}
	st.ProbeCount++
	id := fmt.Sprintf("P%d", st.ProbeCount)
	log := e.Log.WithFields(logrus.Fields{"probe_id": id, "probe_kind": spec.kind})
	started := e.Now()
	guidance := guidanceFor(st, spec)
	var gids []string
	for _, g := range guidance {
		gids = append(gids, g.Key)
	}
	if err := e.append("probe.started", map[string]any{
		"probeId": id, "kind": spec.kind, "sliceId": spec.slice, "attackFocus": spec.focus,
		"hypothesisId": spec.hypothesis, "findingId": spec.finding, "pass": spec.pass, "guidance": gids,
	}); err != nil {
		return probeResult{}, err
	}

	all := append(e.toolDefs(), spec.report.tool)
	only := []model.Tool{spec.report.tool}
	messages := []model.Message{{Role: "user", Content: []model.Block{{Type: model.BlockText, Text: spec.prompt + guidanceSection(guidance)}}}}
	limit := ProbeTurns
	if spec.kind == StepRecon {
		limit = ReconTurns
	}
	var malformed []map[string]any
	contextFull := false
	usage := model.Usage{}

	finish := func(outcome string, value any, obs []Observation, fallbacks []string, detail any) (probeResult, error) {
		ms := e.Now().Sub(started).Milliseconds()
		st.Observations = append(st.Observations, obs...)
		data := map[string]any{
			"probeId": id, "outcome": outcome, "report": value, "observations": obs, "usage": usage,
			"malformedAttempts": malformed, "detail": detail,
		}
		if len(fallbacks) > 0 {
			data["fallback"] = strings.Join(fallbacks, ", ")
		}
		if err := e.append("probe.finished", data); err != nil {
			return probeResult{}, err
		}
		log.WithFields(logrus.Fields{"outcome": outcome, "duration_ms": ms, "input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens}).Info("probe finished")
		return probeResult{probe: id, outcome: outcome, value: value, observations: obs, fallback: contains(fallbacks, FallbackSummary)}, nil
	}

	for turn := 1; turn <= limit+len(malformed); turn++ {
		turnsLeft := limit + len(malformed) - turn + 1
		if contextFull {
			turnsLeft = 1
		}
		last := &messages[len(messages)-1]
		last.Content = append(last.Content, model.Block{Type: model.BlockText, Text: budgetNote(turnsLeft, spec.report.tool.Name)})
		offered := all
		if turnsLeft == 1 {
			offered = only
		}
		req := model.Request{System: e.Prompts["system"].Text, Messages: cloneMessages(messages), Tools: offered}
		reqSHA, toolsSHA := sha(req), sha(offered)
		ex, err := e.Endpoint.Send(ctx, req)
		if err != nil {
			return probeResult{}, err
		}
		var turnErr error
		if e.TurnDone != nil {
			turnErr = e.TurnDone(ex.Usage)
		}
		if turnErr != nil && !errors.Is(turnErr, ErrStopped) {
			return probeResult{}, turnErr
		}
		usage.InputTokens += ex.Usage.InputTokens
		usage.OutputTokens += ex.Usage.OutputTokens
		usage.CacheWriteTokens += ex.Usage.CacheWriteTokens
		usage.CacheReadTokens += ex.Usage.CacheReadTokens
		if err := e.append("model.exchange", map[string]any{
			"probeId": id, "turn": turn, "requestSha256": reqSHA, "toolsSha256": toolsSHA, "exchange": ex,
		}); err != nil {
			return probeResult{}, err
		}
		if turnErr != nil {
			res, err := finish(OutcomeStopped, nil, nil, nil, "stop requested")
			if err != nil {
				return res, err
			}
			return res, turnErr
		}
		fields := logrus.Fields{"turn": turn, "stop_reason": ex.StopReason, "latency_ms": ex.LatencyMs,
			"input_tokens": ex.Usage.InputTokens, "output_tokens": ex.Usage.OutputTokens}
		if ex.StopReason == model.StopError {
			// Endpoints already cut it to status plus 200 characters.
			fields["model_error"] = ex.StopDetail
		}
		log.WithFields(fields).Info("model turn")

		var uses []model.Block
		for _, b := range ex.Content {
			if b.Type == model.BlockToolUse {
				uses = append(uses, b)
			}
		}
		// retry records a malformed turn and asks again; the second one ends the probe.
		retry := func(detail map[string]any, unparsed bool) bool {
			detail["turn"] = turn
			malformed = append(malformed, detail)
			if len(malformed) > MalformedRetries {
				return false
			}
			_ = e.append("probe.retry", map[string]any{"probeId": id, "turn": turn, "detail": detail})
			if len(ex.Content) > 0 {
				messages = append(messages, model.Message{Role: "assistant", Content: ex.Content})
			}
			messages = append(messages, model.Message{Role: "user", Content: correction(uses, detail, unparsed, spec.report.tool.Name)})
			return true
		}

		if ex.StopReason == model.StopMalformed {
			if retry(map[string]any{"reason": "the endpoint could not read the response"}, true) {
				continue
			}
			return finish(OutcomeMalformed, nil, nil, nil, malformed[len(malformed)-1])
		}
		if ex.StopReason == model.StopError {
			return finish(OutcomeError, nil, nil, nil, map[string]any{"status": ex.Status})
		}
		// Refusals are counted as the probe's outcome; no other model is asked.
		if ex.StopReason == model.StopRefusal {
			return finish(OutcomeRefused, nil, nil, nil, ex.StopDetail)
		}
		var rep *model.Block
		for i := range uses {
			if uses[i].Name == spec.report.tool.Name {
				rep = &uses[i]
				break
			}
		}
		if rep != nil {
			p := spec.report.parse(rep.Input)
			var ruled []string
			if len(p.errors) == 0 && spec.soft != nil {
				ruled = spec.soft(p.value)
			}
			soft := append(append([]string{}, p.summaryErrors...), ruled...)
			if len(p.errors) > 0 {
				if retry(map[string]any{"errors": p.errors}, false) {
					continue
				}
				return finish(OutcomeMalformed, nil, nil, nil, malformed[len(malformed)-1])
			}
			if len(soft) > 0 && len(malformed) < MalformedRetries {
				retry(map[string]any{"errors": soft}, false)
				continue
			}
			var fallbacks []string
			if len(p.summaryErrors) > 0 {
				fallbacks = append(fallbacks, FallbackSummary)
			}
			if len(ruled) > 0 {
				fallbacks = append(fallbacks, spec.softName)
			}
			return finish(outcomeOf(spec.report.tool.Name, p.value, p.observations), p.value, p.observations, fallbacks, nil)
		}
		if len(uses) == 0 {
			if retry(map[string]any{"reason": "ended with " + ex.StopReason + " and no report"}, false) {
				continue
			}
			return finish(OutcomeMalformed, nil, nil, nil, malformed[len(malformed)-1])
		}

		messages = append(messages, model.Message{Role: "assistant", Content: ex.Content})
		var results []model.Block
		for _, u := range uses {
			resp, err := e.callTool(ctx, id, turn, u.ID, u.Name, u.Input)
			if err != nil {
				return probeResult{}, err
			}
			content, isErr := resp.Content, resp.Outcome != tools.OutcomeOK
			if isErr {
				content = "refused: " + resp.Reason
			} else {
				content = tools.WrapAsData(u.Name, content)
			}
			results = append(results, model.Block{Type: model.BlockToolResult, ToolUseID: u.ID, Content: content, IsError: isErr})
		}
		messages = append(messages, model.Message{Role: "user", Content: results})
		if turnsLeft == 1 {
			break
		}
		if ex.Usage.InputTokens >= ReportAtInputTokens && turnsLeft > 2 {
			contextFull = true
			if err := e.append("probe.last-turn", map[string]any{"probeId": id, "turn": turn + 1, "reason": "context-budget", "inputTokens": ex.Usage.InputTokens}); err != nil {
				return probeResult{}, err
			}
		}
	}
	return finish(OutcomeTurnLimit, nil, nil, nil, nil)
}

// callTool runs a tool and records it; probe is "" when the pipeline itself calls.
func (e *Engine) callTool(ctx context.Context, probe string, turn int, useID, name string, input json.RawMessage) (tools.Response, error) {
	resp := e.Tools.Call(ctx, name, input)
	if tools.IsUnavailable(resp) {
		return resp, UserError{"The scan's tools container did not answer."}
	}
	if err := e.append("tool.call", map[string]any{"probeId": probe, "turn": turn, "toolUseId": useID, "name": name, "input": input, "result": resp}); err != nil {
		return resp, err
	}
	e.Log.WithFields(logrus.Fields{"probe_id": probe, "tool": name, "outcome": resp.Outcome, "truncated": resp.Truncated}).Debug("tool call")
	if resp.Outcome == tools.OutcomeContainmentFailure {
		return resp, UserError{"A tool reached past the scan's source; the scan was stopped."}
	}
	return resp, nil
}

func outcomeOf(tool string, value any, obs []Observation) string {
	key := strings.TrimPrefix(tool, "report_")
	n := 0
	switch v := value.(type) {
	case slicesReport:
		n = len(v.Slices)
	case hypothesesReport:
		n = len(v.Hypotheses)
	case findingsReport:
		n = len(v.Findings)
	case verdictReport:
		n = 1
	case mergesReport:
		n = len(v.Merges)
	}
	switch {
	case n > 0:
		return key
	case len(obs) > 0:
		return OutcomeObservations
	}
	return "no-" + key
}

func budgetNote(turnsLeft int, tool string) string {
	if turnsLeft == 1 {
		return fmt.Sprintf("This is your last turn: only %s is offered. Call %s now with what you have found so far.", tool, tool)
	}
	return fmt.Sprintf("You have %d tool turns left, counting this one. On the last one only %s is offered.", turnsLeft, tool)
}

// correction answers every tool call of a malformed turn, then says what was wrong.
func correction(uses []model.Block, detail map[string]any, unparsed bool, tool string) []model.Block {
	why, _ := detail["reason"].(string)
	if errs, ok := detail["errors"].([]string); ok {
		why = "invalid fields: " + strings.Join(errs, ", ")
	}
	var out []model.Block
	for _, u := range uses {
		out = append(out, model.Block{Type: model.BlockToolResult, ToolUseID: u.ID, Content: "not run: the response was malformed (" + why + ")", IsError: true})
	}
	ask := fmt.Sprintf("Your last response was malformed (%s). Call %s exactly once with valid input; an empty list is allowed.", why, tool)
	if unparsed {
		ask = fmt.Sprintf("Your last response could not be read (%s). Send it again with well-formed tool calls.", why)
	}
	return append(out, model.Block{Type: model.BlockText, Text: ask})
}

func cloneMessages(m []model.Message) []model.Message {
	out := make([]model.Message, len(m))
	for i, msg := range m {
		out[i] = model.Message{Role: msg.Role, Content: append([]model.Block(nil), msg.Content...)}
	}
	return out
}
