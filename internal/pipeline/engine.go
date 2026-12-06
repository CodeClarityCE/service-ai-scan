package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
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
	// Heartbeat is called after every model turn.
	Heartbeat func()
	// StopRequested is checked between model turns; nil never stops.
	StopRequested func() bool
}

// Outcome is what a step leads to: a next step, a checkpoint to wait at, or the end.
type Outcome struct {
	Next *Step
	Wait *View
	Done bool
}

// Start returns the first pipeline step after the source snapshot.
func Start(st *State, mode string, now time.Time) Step {
	st.Mode = mode
	st.StartedAt = now
	return Step{Kind: StepRecon}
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

// Progress is #499's progress line.
type Progress struct {
	Stage          string `json:"stage"`
	ElapsedMs      int64  `json:"elapsedMs"`
	DriverMs       int64  `json:"driverMs"`
	ProbesDone     int    `json:"probesDone"`
	HypothesesLeft int    `json:"hypothesesLeft"`
	Pass           int    `json:"pass"`
	PassMax        int    `json:"passMax"`
	EstimateMs     int64  `json:"estimateMs"`
}

// ProgressOf computes the progress line from the state.
func ProgressOf(st *State, stage string, now time.Time) Progress {
	p := Progress{Stage: stage, DriverMs: st.DriverMs, ProbesDone: st.ProbeCount, PassMax: PassMax}
	if !st.StartedAt.IsZero() {
		p.ElapsedMs = now.Sub(st.StartedAt).Milliseconds()
	}
	left := len(st.Queue)
	probesLeft := len(st.Queue) * PassMax
	if st.Iteration != nil {
		left++
		p.Pass = st.Iteration.Passes + 1
		probesLeft += PassMax - st.Iteration.Passes
	}
	if len(st.Hypotheses) == 0 || stage == StepRecon || stage == StepTriage {
		// Before iteration: the triage probes left and a full iteration cap.
		for _, s := range st.Slices {
			if s.Active() && !triaged(st, s.Key) {
				probesLeft++
			}
		}
		probesLeft += MaxHypotheses * PassMax
		left = MaxHypotheses
	}
	p.HypothesesLeft = left
	p.EstimateMs = median(st.ProbeMs) * int64(probesLeft+1)
	return p
}

func triaged(st *State, slice string) bool {
	return contains(st.Triaged, slice)
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]int64(nil), v...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	return c[len(c)/2]
}
