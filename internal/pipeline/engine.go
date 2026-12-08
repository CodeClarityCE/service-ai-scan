package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/sirupsen/logrus"
)

// Tools is the worker's side of the tools container.
type Tools interface {
	Call(ctx context.Context, tool string, input json.RawMessage) tools.Response
}

// Recorder appends events to the scan record.
type Recorder interface {
	Append(eventType string, data any) error
}

// Engine runs pipeline steps. One step runs at a time per scan.
type Engine struct {
	Endpoint model.Endpoint
	Tools    Tools
	Record   Recorder
	Prompts  Prompts
	Now      func() time.Time
	Log      logrus.FieldLogger
	// TurnDone is called after every model turn with its usage, before the exchange is recorded. An
	// error wrapping ErrStopped ends the probe after recording it; any other error ends the step at once.
	TurnDone func(usage model.Usage) error
	// BeforeProbe is called before each probe starts. An error wrapping ErrStopped ends the step for a
	// stop; ErrSkipProbe skips the probe; any other error ends the step at once.
	BeforeProbe func() error
	// Skipped reports whether a person skipped a hypothesis that has run the given passes; nil skips none.
	Skipped func(key string, passes int) (bool, error)
}

// ErrStopped is wrapped by TurnDone's error when the scan must stop.
var ErrStopped = errors.New("scan stop requested")

// ErrSkipProbe is BeforeProbe's answer when a probe must not run, like a merge past the cost cap.
var ErrSkipProbe = errors.New("probe skipped")

// Outcome is what a step leads to: a next step, a checkpoint to wait at, or the end.
type Outcome struct {
	Next *Step
	Wait *View
	Done bool
}

// Start returns the first pipeline step after the source snapshot.
func Start(st *State, mode string) Step {
	st.Mode = mode
	return Step{Kind: StepRecon}
}

// WrapUp ends a stopped scan's pipeline: the iterated hypothesis ends, then merge and the citation
// check run on the findings so far. No new verifier probes run.
func (e *Engine) WrapUp(ctx context.Context, st *State) error {
	if e.Prompts == nil {
		e.Prompts = DefaultPrompts()
	}
	if st.Iteration != nil {
		if err := e.endHypothesis(st, "scan-stopped"); err != nil {
			return err
		}
	}
	st.Queue, st.ToVerify, st.StopAll = nil, nil, true
	if !st.Merged {
		if _, err := e.merge(ctx, st); err != nil {
			return err
		}
	}
	return e.checkCitations(ctx, st)
}

// Run runs one step. answer is the stored answer for an apply step.
func (e *Engine) Run(ctx context.Context, st *State, step Step, answer *Answer) (Outcome, error) {
	if e.Prompts == nil {
		e.Prompts = DefaultPrompts()
	}
	switch step.Kind {
	case StepRecon:
		return e.recon(ctx, st)
	case StepTriage:
		return e.triage(ctx, st, step.Key)
	case StepPass:
		return e.pass(ctx, st, step)
	case StepVerify:
		return e.verify(ctx, st, step.Key)
	case StepMerge:
		return e.merge(ctx, st)
	case StepCitations:
		return e.citations(ctx, st)
	case StepApply:
		if answer == nil {
			return Outcome{}, fmt.Errorf("apply step without an answer")
		}
		return e.apply(st, *answer)
	case StepFinish:
		return e.finish(st)
	}
	return Outcome{}, fmt.Errorf("unknown step kind %q", step.Kind)
}

func (e *Engine) append(eventType string, data any) error {
	return e.Record.Append(eventType, data)
}

// toolDefs are the read-only tools offered to every probe.
func (e *Engine) toolDefs() []model.Tool {
	var out []model.Tool
	for _, d := range tools.Definitions() {
		out = append(out, model.Tool{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
	}
	return out
}

func next(s Step) (Outcome, error) { return Outcome{Next: &s}, nil }

// guidanceFor is the guidance a probe receives: notes on its slice, hypothesis or finding.
func guidanceFor(st *State, p probeSpec) []Guidance {
	var out []Guidance
	for _, g := range st.Guidance {
		switch {
		case g.TargetKind == "slice" && g.TargetID == p.slice && p.slice != "":
			out = append(out, g)
		case g.TargetKind == "hypothesis" && g.TargetID == p.hypothesis && p.hypothesis != "":
			out = append(out, g)
		case g.TargetKind == "finding" && ((g.TargetID == p.finding && p.finding != "") || (g.Hypothesis != "" && g.Hypothesis == p.hypothesis)):
			out = append(out, g)
		}
	}
	return out
}

func guidanceSection(gs []Guidance) string {
	if len(gs) == 0 {
		return ""
	}
	var lines []string
	for _, g := range gs {
		lines = append(lines, fmt.Sprintf("- %s (on %s %s): %s", g.Key, g.TargetKind, g.TargetID, g.Text))
	}
	return "\n\nGuidance from the person steering this scan:\n" + strings.Join(lines, "\n") + "\n"
}

// Counts is what only the pipeline knows for the progress line.
type Counts struct {
	HypothesesLeft int `json:"hypothesesLeft"`
	Pass           int `json:"pass"`
	PassMax        int `json:"passMax"`
	ProbesLeft     int `json:"probesLeft"`
	ProbesDone     int `json:"probesDone"`
}

// CountsOf reads the progress counts from the state; before iteration it assumes a full cap.
func CountsOf(st *State) Counts {
	c := Counts{PassMax: PassMax, ProbesDone: st.ProbeCount, HypothesesLeft: len(st.Queue)}
	c.ProbesLeft = len(st.Queue) * PassMax
	if st.Iteration != nil {
		c.HypothesesLeft++
		c.Pass = st.Iteration.Passes + 1
		c.ProbesLeft += PassMax - st.Iteration.Passes
	}
	if !st.Picked {
		for _, s := range st.Slices {
			if s.Active() && !contains(st.Triaged, s.Key) {
				c.ProbesLeft++
			}
		}
		c.HypothesesLeft = MaxHypotheses
		c.ProbesLeft += MaxHypotheses * PassMax
	}
	if !st.Merged {
		c.ProbesLeft++
	}
	return c
}
