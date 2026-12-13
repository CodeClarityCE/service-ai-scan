// Package replay runs a scan again from its record: recorded model responses, tool results and
// checkpoint answers are fed back by step and turn, and the new events must match the old.
package replay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// Report says what a replay fed back and where prompts drifted.
type Report struct {
	Exchanges   int
	ToolCalls   int
	Checkpoints int
	// Drift lists each model request whose prompt or tool schema differs from the recorded one.
	Drift []string
}

// ErrDrift is returned when a prompt or tool schema changed and drift is not allowed.
var ErrDrift = errors.New("prompt drift")

type exchangeEvent struct {
	ProbeID       string         `json:"probeId"`
	Turn          int            `json:"turn"`
	RequestSHA256 string         `json:"requestSha256"`
	ToolsSHA256   string         `json:"toolsSha256"`
	Exchange      model.Exchange `json:"exchange"`
}

type toolEvent struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Result tools.Response  `json:"result"`
}

type answerEvent struct {
	CheckpointID string            `json:"checkpointId"`
	Decision     pipeline.Decision `json:"decision"`
	DecidedBy    string            `json:"decidedBy"`
	DecisionMs   int64             `json:"decisionMs"`
	WhyCount     int               `json:"whyCount"`
}

// unsupported events come from the runner, not the pipeline: replay takes finished records only.
var unsupported = map[string]string{
	"scan.failed": "the scan failed", "probe.skipped": "a probe was skipped at the cost cap",
}

// errStopPoint ends the replay where a stopped scan was waiting; its wrap-up follows.
var errStopPoint = errors.New("the scan was stopped here")

// withoutAbandoned drops each cut-off attempt's events and the runner's step.abandoned marker,
// leaving the events of the steps that completed.
func withoutAbandoned(events []record.Event) ([]record.Event, error) {
	var kept []record.Event
	for _, e := range events {
		if e.Type != "step.abandoned" {
			kept = append(kept, e)
			continue
		}
		var m struct {
			FromEvent *int `json:"fromEvent"`
		}
		if err := json.Unmarshal(e.Data, &m); err != nil || m.FromEvent == nil {
			return nil, fmt.Errorf("event %d: the record does not say where the abandoned attempt began", e.Seq)
		}
		for len(kept) > 0 && kept[len(kept)-1].Seq >= *m.FromEvent {
			kept = kept[:len(kept)-1]
		}
	}
	return kept, nil
}

func sum(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type feed struct {
	exchanges []exchangeEvent
	toolCalls []toolEvent
	answers   []answerEvent
	// skips holds the passes each skipped hypothesis had run when it ended.
	skips  map[string]int
	report *Report
	allow  bool
}

// Send feeds back the next recorded exchange after checking the request against it.
func (f *feed) Send(_ context.Context, req model.Request) (model.Exchange, error) {
	if f.report.Exchanges >= len(f.exchanges) {
		return model.Exchange{}, fmt.Errorf("the replay asked for model request %d; the record has %d", f.report.Exchanges+1, len(f.exchanges))
	}
	ex := f.exchanges[f.report.Exchanges]
	f.report.Exchanges++
	var drift []string
	if sum(req.Tools) != ex.ToolsSHA256 {
		drift = append(drift, fmt.Sprintf("%s turn %d: the tool schema differs", ex.ProbeID, ex.Turn))
	} else if sum(req) != ex.RequestSHA256 {
		drift = append(drift, fmt.Sprintf("%s turn %d: the prompt differs", ex.ProbeID, ex.Turn))
	}
	f.report.Drift = append(f.report.Drift, drift...)
	if len(drift) > 0 && !f.allow {
		return model.Exchange{}, fmt.Errorf("%w: %s", ErrDrift, drift[0])
	}
	return ex.Exchange, nil
}

// Settings implements model.Endpoint.
func (f *feed) Settings() map[string]any { return map[string]any{"kind": "replay"} }

// Call feeds back the next recorded tool result; a different call means the pipeline changed.
func (f *feed) Call(_ context.Context, tool string, input json.RawMessage) tools.Response {
	i := f.report.ToolCalls
	f.report.ToolCalls++
	if i >= len(f.toolCalls) {
		return tools.Response{Outcome: tools.OutcomeRefused, Reason: "replay: the record has no more tool calls"}
	}
	c := f.toolCalls[i]
	if c.Name != tool || !sameJSON(c.Input, input) {
		return tools.Response{Outcome: tools.OutcomeRefused, Reason: fmt.Sprintf("replay: tool call %d was %s %s in the record", i+1, c.Name, c.Input)}
	}
	return c.Result
}

func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// collector keeps the events the replay writes.
type collector struct{ events []record.Event }

func (c *collector) Append(t string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	c.events = append(c.events, record.Event{Type: t, Data: raw})
	return nil
}

// Run replays the record in dir. With allowDrift a changed prompt is reported, not fatal.
func Run(ctx context.Context, dir string, allowDrift bool) (Report, error) {
	rep := Report{}
	rec, err := record.Read(dir)
	if err != nil {
		return rep, err
	}
	events, err := withoutAbandoned(rec.Events)
	if err != nil {
		return rep, err
	}
	// A scan stopped at a checkpoint ends with the runner's scan.stopped after its wrap-up.
	stopped := len(events) > 0 && events[len(events)-1].Type == "scan.stopped"
	if stopped {
		events = events[:len(events)-1]
	}
	f := &feed{report: &rep, allow: allowDrift, skips: map[string]int{}}
	for _, e := range events {
		if why, ok := unsupported[e.Type]; ok {
			return rep, fmt.Errorf("replay takes finished records only: %s", why)
		}
		var err error
		switch e.Type {
		case "model.exchange":
			var x exchangeEvent
			err = json.Unmarshal(e.Data, &x)
			f.exchanges = append(f.exchanges, x)
		case "tool.call":
			var x toolEvent
			err = json.Unmarshal(e.Data, &x)
			f.toolCalls = append(f.toolCalls, x)
		case "checkpoint.answered":
			var x answerEvent
			err = json.Unmarshal(e.Data, &x)
			f.answers = append(f.answers, x)
		case "iteration.stopped":
			var x struct {
				HypothesisID string `json:"hypothesisId"`
				Reason       string `json:"reason"`
				Passes       int    `json:"passes"`
			}
			err = json.Unmarshal(e.Data, &x)
			if x.Reason == pipeline.StopSkipped {
				f.skips[x.HypothesisID] = x.Passes
			}
		case "probe.finished":
			var x struct {
				Outcome string `json:"outcome"`
			}
			err = json.Unmarshal(e.Data, &x)
			if x.Outcome == pipeline.OutcomeStopped {
				return rep, errors.New("replay takes finished records only: a probe was cut short by a stop")
			}
		}
		if err != nil {
			return rep, fmt.Errorf("event %d (%s): %w", e.Seq, e.Type, err)
		}
	}
	mode, _ := rec.Header["mode"].(string)
	out := &collector{}
	log := logrus.New()
	log.SetOutput(io.Discard)
	e := &pipeline.Engine{Endpoint: f, Tools: f, Record: out, Log: log, Now: func() time.Time { return time.Time{} },
		Skipped: func(key string, passes int) (bool, error) {
			at, ok := f.skips[key]
			return ok && at == passes, nil
		}}
	decide := func(pipeline.View) (pipeline.Answer, error) {
		if rep.Checkpoints >= len(f.answers) && stopped {
			return pipeline.Answer{}, errStopPoint
		}
		if rep.Checkpoints >= len(f.answers) {
			return pipeline.Answer{}, fmt.Errorf("the replay reached checkpoint %d; the record answered %d", rep.Checkpoints+1, len(f.answers))
		}
		a := f.answers[rep.Checkpoints]
		rep.Checkpoints++
		return pipeline.Answer{CheckpointID: a.CheckpointID, Decision: a.Decision, DecidedBy: a.DecidedBy, DecisionMs: a.DecisionMs, WhyCount: a.WhyCount}, nil
	}
	st := &pipeline.State{}
	err = pipeline.Drive(ctx, e, st, mode, decide)
	if errors.Is(err, errStopPoint) {
		err = e.WrapUp(ctx, st)
	} else if err == nil && stopped {
		err = errors.New("the record was stopped, but the replay ran to its end")
	}
	if err != nil {
		return rep, err
	}
	return rep, compare(events, out.events)
}

// compare checks the replayed events against the recorded ones, apart from request hashes.
func compare(want, got []record.Event) error {
	norm := func(e record.Event) any {
		var v any
		_ = json.Unmarshal(e.Data, &v)
		if m, ok := v.(map[string]any); ok && e.Type == "model.exchange" {
			delete(m, "requestSha256")
			delete(m, "toolsSha256")
		}
		return v
	}
	for i := range max(len(want), len(got)) {
		if i >= len(want) || i >= len(got) {
			return fmt.Errorf("the replay wrote %d events; the record has %d", len(got), len(want))
		}
		if want[i].Type != got[i].Type || !reflect.DeepEqual(norm(want[i]), norm(got[i])) {
			return fmt.Errorf("event %d differs: the record has %s, the replay wrote %s", i, want[i].Type, got[i].Type)
		}
	}
	return nil
}
