package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// endpoint answers from a function and keeps every request.
type endpoint struct {
	reply    func(req model.Request, i int) model.Exchange
	requests []model.Request
}

func (e *endpoint) Settings() map[string]any { return map[string]any{"kind": "test"} }

func (e *endpoint) Send(_ context.Context, req model.Request) (model.Exchange, error) {
	e.requests = append(e.requests, req)
	return e.reply(req, len(e.requests)-1), nil
}

// fakeTools answers edge_scan with a fixed listener and every other call with a short text.
type fakeTools struct{ edge string }

func (f fakeTools) Call(_ context.Context, tool string, _ json.RawMessage) tools.Response {
	if tool == tools.EdgeScan {
		return tools.Response{Outcome: tools.OutcomeOK, Content: f.edge}
	}
	return tools.Response{Outcome: tools.OutcomeOK, Content: "src/a.ts (lines 1-1 of 1)\n    1| x"}
}

type events struct{ types []string }

func (e *events) Append(t string, _ any) error { e.types = append(e.types, t); return nil }

func newEngine(ep *endpoint, edge string) (*Engine, *events) {
	log := logrus.New()
	log.SetOutput(io.Discard)
	ev := &events{}
	return &Engine{Endpoint: ep, Tools: fakeTools{edge: edge}, Record: ev, Log: log, Now: time.Now}, ev
}

func call(name string, input any) model.Exchange {
	b, _ := json.Marshal(input)
	return model.Exchange{Status: 200, StopReason: model.StopToolUse, Content: []model.Block{{Type: model.BlockToolUse, ID: "c", Name: name, Input: b}}}
}

func handlers(n int) []any {
	var out []any
	for i := 1; i <= n; i++ {
		out = append(out, map[string]any{
			"kind": "handler", "exposure": "network-login", "title": fmt.Sprintf("Route %d", i),
			"entryPoints": []string{fmt.Sprintf("src/r%d.ts", i)}, "description": "d", "reason": "r",
			"summary": "A logged-in user reaches this route", "rank": i,
		})
	}
	return out
}

func TestReconKeepsThirtyHandlerSlicesAndAddsTheMissingEdgeSlice(t *testing.T) {
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return call(ToolSlices, map[string]any{"slices": handlers(32), "inventory": []any{}, "observations": []any{}})
	}}
	e, _ := newEngine(ep, "src/a.ts:3 codeclarity-edge-listener-http")
	st := &State{}
	out, err := e.Run(context.Background(), st, Start(st, "companion"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(ep.requests) != 2 || !strings.Contains(lastText(ep.requests[1]), "listener file src/a.ts is in no edge slice") {
		t.Fatalf("want one retry naming the listener file, got %d requests", len(ep.requests))
	}
	kept := 0
	for _, s := range st.Slices[:32] {
		if s.Kept {
			kept++
		}
	}
	if kept != SliceCeiling || !strings.Contains(st.Slices[31].Why, "past the ceiling of 30") {
		t.Fatalf("kept %d handler slices; last why %q", kept, st.Slices[31].Why)
	}
	edge := st.Slices[32]
	if edge.Kind != "edge" || edge.Title != "Edge: src/a.ts" || edge.Source != "harness" || !edge.Active() {
		t.Fatalf("edge slice %+v", edge)
	}
	// The two slices past the ceiling are listed as coverage gaps, with nothing suggested.
	if len(st.Coverage) != 2 || st.Coverage[0].File != "src/r31.ts" || st.Coverage[1].File != "src/r32.ts" || st.Coverage[0].Source != "ceiling" {
		t.Fatalf("coverage %+v", st.Coverage)
	}
	if out.Wait == nil || out.Wait.Kind != CheckpointRecon || len(out.Wait.Items) != 35 || out.Wait.Items[34].Suggestion != nil {
		t.Fatalf("outcome %+v", out)
	}
}

func lastText(req model.Request) string {
	var b strings.Builder
	for _, c := range req.Messages[len(req.Messages)-1].Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

func TestAProbeReportsOnTheTurnAfterItsInputReaches96KTokens(t *testing.T) {
	ep := &endpoint{reply: func(req model.Request, i int) model.Exchange {
		if i == 0 {
			ex := call("list_directory", map[string]any{"path": "."})
			ex.Usage.InputTokens = ReportAtInputTokens
			return ex
		}
		return call(ToolSlices, map[string]any{"slices": []any{}, "inventory": []any{}, "observations": []any{}})
	}}
	e, ev := newEngine(ep, "no results")
	st := &State{}
	if _, err := e.Run(context.Background(), st, Start(st, "companion"), nil); err != nil {
		t.Fatal(err)
	}
	second := ep.requests[1]
	if len(second.Tools) != 1 || second.Tools[0].Name != ToolSlices || !strings.Contains(lastText(second), "This is your last turn") {
		t.Fatalf("second turn offered %d tools", len(second.Tools))
	}
	if !strings.Contains(strings.Join(ev.types, " "), "probe.last-turn") {
		t.Fatal("the forced report must be recorded")
	}
}

func TestAnUnreadableResponseIsRetriedOnceThenTheProbeIsMalformed(t *testing.T) {
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return model.Exchange{Status: 500, StopReason: model.StopMalformed}
	}}
	e, ev := newEngine(ep, "no results")
	st := &State{}
	if _, err := e.Run(context.Background(), st, Start(st, "companion"), nil); err != nil {
		t.Fatal(err)
	}
	if len(ep.requests) != 2 || !strings.Contains(lastText(ep.requests[1]), "could not be read") {
		t.Fatalf("got %d requests", len(ep.requests))
	}
	if got := strings.Join(ev.types, " "); !strings.Contains(got, "probe.retry model.exchange probe.finished") {
		t.Fatalf("events %s", got)
	}
}

func TestATooLongVerdictSummaryIsCutToTwentyFiveWordsAfterTheRetry(t *testing.T) {
	long := strings.TrimSpace(strings.Repeat("word ", 30))
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return call(ToolVerdict, map[string]any{"verdict": "refuted", "summary": long, "reason": "no path", "sourceToSink": []any{}, "observations": []any{}})
	}}
	e, _ := newEngine(ep, "")
	st := &State{
		Findings:   []Finding{{Key: "F1", File: "src/a.ts", StartLine: 1, EndLine: 1, Focus: "xss", Hypothesis: "H1"}},
		ToVerify:   []string{"F1"},
		Iteration:  &Iteration{Hypothesis: "H1", Passes: 1, Known: []string{"F1"}},
		Hypotheses: []Hypothesis{{Key: "H1", Slice: "S1", Focus: "xss"}},
		Slices:     []Slice{{Key: "S1", Kept: true}},
	}
	if _, err := e.Run(context.Background(), st, Step{Kind: StepVerify, Key: "F1"}, nil); err != nil {
		t.Fatal(err)
	}
	v := st.Findings[0].Verdict
	if len(ep.requests) != 2 || !v.Fallback || len(strings.Fields(v.Summary)) != VerdictSummaryWords || !strings.HasSuffix(v.Summary, "...") {
		t.Fatalf("%d requests, verdict %+v", len(ep.requests), v)
	}
}

func TestAConfirmationWithoutAdviceIsAskedOnceMoreAndStillCounts(t *testing.T) {
	advice := map[string]any{"attacker": "any user", "impact": "reads all rows", "fix": "check the owner", "test": "another user gets 403"}
	for name, c := range map[string]struct {
		given any
		want  bool
	}{"given on the retry": {advice, true}, "never given": {nil, false}} {
		t.Run(name, func(t *testing.T) {
			ep := &endpoint{}
			ep.reply = func(model.Request, int) model.Exchange {
				in := map[string]any{"verdict": "confirmed", "summary": "It is real.", "reason": "traced", "observations": []any{},
					"sourceToSink": []any{map[string]any{"file": "src/a.ts", "line": 1, "description": "input"}}}
				if c.given != nil && len(ep.requests) > 1 {
					in["advice"] = c.given
				}
				return call(ToolVerdict, in)
			}
			e, _ := newEngine(ep, "")
			st := &State{
				Findings:   []Finding{{Key: "F1", File: "src/a.ts", StartLine: 1, EndLine: 1, Focus: "xss", Hypothesis: "H1"}},
				ToVerify:   []string{"F1"},
				Iteration:  &Iteration{Hypothesis: "H1", Passes: 1, Known: []string{"F1"}},
				Hypotheses: []Hypothesis{{Key: "H1", Slice: "S1", Focus: "xss"}},
				Slices:     []Slice{{Key: "S1", Kept: true}},
			}
			if _, err := e.Run(context.Background(), st, Step{Kind: StepVerify, Key: "F1"}, nil); err != nil {
				t.Fatal(err)
			}
			v := st.Findings[0].Verdict
			if len(ep.requests) != 2 || !v.Accepted || v.Summary != "It is real." || (v.Advice != nil) != c.want {
				t.Fatalf("%d requests, verdict %+v", len(ep.requests), v)
			}
		})
	}
}

func TestTheQueueRunsWithoutAsking(t *testing.T) {
	st := &State{
		Slices:     []Slice{{Key: "S1", Kept: true}},
		Hypotheses: []Hypothesis{{Key: "H1", Slice: "S1"}, {Key: "H2", Slice: "S1"}},
		Queue:      []string{"H2"},
		Iteration:  &Iteration{Hypothesis: "H1", Passes: 1},
	}
	e, _ := newEngine(nil, "")
	out, err := e.afterPass(st)
	if err != nil || out.Wait != nil || out.Next == nil || *out.Next != (Step{Kind: StepPass, Key: "H1", Pass: 2}) {
		t.Fatalf("after the first pass: %+v, %v", out, err)
	}
	st.Iteration.Passes = PassMax
	out, err = e.afterPass(st)
	if err != nil || out.Wait != nil || out.Next == nil || *out.Next != (Step{Kind: StepPass, Key: "H2", Pass: 1}) {
		t.Fatalf("after the last pass: %+v, %v", out, err)
	}
}

func TestADecisionNamingUnknownItemsIsRefused(t *testing.T) {
	v := View{Kind: CheckpointTriage, Catalog: Catalog, Slices: []SliceRef{{ID: "S1"}}, Items: []Item{{ID: "H1", Type: "hypothesis"}}}
	add, _ := json.Marshal([]NewHypothesis{{SliceID: "S9", AttackFocus: "telepathy", Reason: ""}})
	errs := CheckDecision(v, Decision{Kind: CheckpointTriage, Accept: []string{"H1", "H7"}, Reject: []string{"H1"}, Add: add, Marks: map[string]string{"H1": "guessed"}})
	want := []string{"unknown hypothesis H7", "hypothesis H1 is both accepted and rejected", "unknown slice S9",
		"attack focus telepathy is not in the catalog", "an added hypothesis needs a reason", "mark of H1 must be suggested or typed",
		"missing mark for H7", "missing mark for add:0"}
	if strings.Join(errs, "; ") != strings.Join(want, "; ") {
		t.Fatalf("errors %v", errs)
	}
}

func TestADecisionNeedsAMarkForEachDecidedItem(t *testing.T) {
	v := View{Kind: CheckpointTriage, Catalog: Catalog, Slices: []SliceRef{{ID: "S1"}},
		Items: []Item{{ID: "H1", Type: "hypothesis"}, {ID: "H2", Type: "hypothesis"}, {ID: "H3", Type: "hypothesis"}}}
	add, _ := json.Marshal([]NewHypothesis{{SliceID: "S1", AttackFocus: Catalog[0], Reason: "why"}})
	d := Decision{Kind: CheckpointTriage, Accept: []string{"H1"}, Reject: []string{"H2"}, Add: add,
		Guidance: []GuidanceInput{guidanceOn("hypothesis", "H3", "look here")}}
	if errs := CheckDecision(v, d); strings.Join(errs, "; ") != "marks are required" {
		t.Fatalf("errors %v", errs)
	}
	d.Marks = map[string]string{"H1": "suggested", "H3": "typed"}
	want := "missing mark for H2; missing mark for add:0; missing mark for guidance:0"
	if errs := CheckDecision(v, d); strings.Join(errs, "; ") != want {
		t.Fatalf("errors %v", errs)
	}
	d.Marks["H2"], d.Marks["add:0"], d.Marks["guidance:0"] = "typed", "typed", "typed"
	if errs := CheckDecision(v, d); len(errs) > 0 {
		t.Fatalf("a fully marked decision was refused: %v", errs)
	}
}

func TestAnIterationAnswerAnOlderVersionAskedForStillApplies(t *testing.T) {
	v := View{Kind: CheckpointIteration, Hypothesis: "H1", Items: []Item{{ID: "H1", Type: "hypothesis"}}}
	for action, want := range map[string]Step{
		"continue": {Kind: StepPass, Key: "H1", Pass: 1},
		"stop":     {Kind: StepPass, Key: "H2", Pass: 1},
		"stop-all": {Kind: StepMerge},
	} {
		d := Decision{Kind: CheckpointIteration, Action: action, Marks: map[string]string{"H1": "typed"}}
		if errs := CheckDecision(v, d); len(errs) > 0 {
			t.Fatalf("%s refused: %v", action, errs)
		}
		st := &State{
			Slices:     []Slice{{Key: "S1", Kept: true}},
			Hypotheses: []Hypothesis{{Key: "H1", Slice: "S1"}, {Key: "H2", Slice: "S1"}},
			Queue:      []string{"H2"},
			Iteration:  &Iteration{Hypothesis: "H1"},
		}
		e, _ := newEngine(nil, "")
		out, err := e.applyIteration(st, d)
		if err != nil || out.Next == nil || *out.Next != want {
			t.Fatalf("%s: %+v, %v", action, out, err)
		}
	}
}

func TestTheServicesOwnAnswerNeedsNoMarks(t *testing.T) {
	v := View{Kind: CheckpointTriage, Items: []Item{{ID: "H4", Type: "hypothesis"}}}
	if errs := checkDecision(v, PassDecision(v), false); len(errs) > 0 {
		t.Fatalf("the pass decision was refused: %v", errs)
	}
}

func guidanceOn(kind, id, text string) GuidanceInput {
	var g GuidanceInput
	g.Target.Kind, g.Target.ID, g.Text = kind, id, text
	return g
}

// finished keeps the data of every probe.finished event.
type finished struct{ data []map[string]any }

func (f *finished) Append(t string, d any) error {
	if t == "probe.finished" {
		f.data = append(f.data, d.(map[string]any))
	}
	return nil
}

func TestEdgeTriageNeedsALikelihoodForEveryFocusThenFallsBack(t *testing.T) {
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return call(ToolHypotheses, map[string]any{"hypotheses": []any{map[string]any{
			"attackFocus": "xss", "reason": "r", "likelihood": 0.4, "severity": "high", "summary": "short", "overlapsWith": []any{},
		}}, "observations": []any{}})
	}}
	e, _ := newEngine(ep, "")
	rec := &finished{}
	e.Record = rec
	st := &State{Slices: []Slice{{Key: "S1", Kind: "edge", Kept: true, Title: "Edge", EntryPoints: []string{"src/a.ts"}}}}
	if _, err := e.Run(context.Background(), st, Step{Kind: StepTriage, Key: "S1"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(ep.requests) != 2 || !strings.Contains(lastText(ep.requests[1]), "no likelihood for attack focus injection") {
		t.Fatalf("want one retry naming the missing foci, got %d requests", len(ep.requests))
	}
	d := rec.data[len(rec.data)-1]
	if d["fallback"] != "focus-fallback" || len(st.Hypotheses) != 1 {
		t.Fatalf("fallback %v, %d hypotheses", d["fallback"], len(st.Hypotheses))
	}
}

func TestAHandlerTriageMayLeaveOutFoci(t *testing.T) {
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return call(ToolHypotheses, map[string]any{"hypotheses": []any{}, "observations": []any{}})
	}}
	e, _ := newEngine(ep, "")
	st := &State{Slices: []Slice{{Key: "S1", Kind: "handler", Kept: true, Title: "Route", EntryPoints: []string{"src/a.ts"}}}}
	if _, err := e.Run(context.Background(), st, Step{Kind: StepTriage, Key: "S1"}, nil); err != nil {
		t.Fatal(err)
	}
	if len(ep.requests) != 1 {
		t.Fatalf("a handler slice was retried: %d requests", len(ep.requests))
	}
}

func TestTheRecordNamesTheSummaryFallbackOnlyForSummaryRules(t *testing.T) {
	ep := &endpoint{reply: func(model.Request, int) model.Exchange {
		return call(ToolSlices, map[string]any{"slices": handlers(1), "inventory": []any{}, "observations": []any{}})
	}}
	e, _ := newEngine(ep, "src/a.ts:3 codeclarity-edge-listener-http")
	rec := &finished{}
	e.Record = rec
	st := &State{}
	if _, err := e.Run(context.Background(), st, Start(st, "companion"), nil); err != nil {
		t.Fatal(err)
	}
	if d := rec.data[0]; d["fallback"] != "edge-fallback" {
		t.Fatalf("recon fallback recorded as %v", d["fallback"])
	}
}
