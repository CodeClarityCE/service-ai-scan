package scan

import (
	"context"
	"slices"
	"time"
)

// Progress is the progress line kept on the scan row after each step .
type Progress struct {
	Stage      string `json:"stage"`
	ProbesDone int    `json:"probesDone"`
	// ElapsedMs is wall time since the scan started, RunningMs time inside steps,
	// DriverMs time spent waiting for people at checkpoints.
	ElapsedMs      int64 `json:"elapsedMs"`
	RunningMs      int64 `json:"runningMs"`
	DriverMs       int64 `json:"driverMs"`
	HypothesesLeft *int  `json:"hypothesesLeft,omitempty"`
	// HypothesesCap is the most hypotheses triage may pick; set until it has picked.
	HypothesesCap   *int `json:"hypothesesCap,omitempty"`
	HypothesesFound *int `json:"hypothesesFound,omitempty"`
	// SlicesDone, SlicesTotal and Slice, the one being triaged, are set during triage only.
	SlicesDone  *int           `json:"slicesDone,omitempty"`
	SlicesTotal *int           `json:"slicesTotal,omitempty"`
	Slice       *ProgressSlice `json:"slice,omitempty"`
	CurrentPass *int           `json:"currentPass,omitempty"`
	MaxPasses   *int           `json:"maxPasses,omitempty"`
	EstimateMs  *int64         `json:"estimateMs,omitempty"`
	// Hypothesis is the one the iteration passes are on.
	Hypothesis *ProgressHypothesis `json:"hypothesis,omitempty"`
	// CostUSD and CostCapUSD are set on hosted endpoints only.
	CostUSD    *float64 `json:"costUsd,omitempty"`
	CostCapUSD *float64 `json:"costCapUsd,omitempty"`
	// InputTokens and OutputTokens add up every model turn of the scan.
	InputTokens  int `json:"inputTokens"`
	OutputTokens int `json:"outputTokens"`
	// LastResponseAt is when the model last finished a turn.
	LastResponseAt *time.Time `json:"lastResponseAt,omitempty"`
}

// ProgressSlice names a slice on the progress line.
type ProgressSlice struct {
	Key   string `json:"key"`
	Title string `json:"title"`
}

// ProgressHypothesis names a hypothesis on the progress line.
type ProgressHypothesis struct {
	Key     string `json:"key"`
	Summary string `json:"summary"`
}

// PipelineProgress is what only the pipeline knows; nil fields are left out.
type PipelineProgress struct {
	HypothesesLeft  *int
	HypothesesCap   *int
	HypothesesFound *int
	SlicesDone      *int
	SlicesTotal     *int
	Slice           *ProgressSlice
	CurrentPass     *int
	MaxPasses       *int
	// ProbesLeft is the most probes the scan may still run.
	ProbesLeft *int
	Hypothesis *ProgressHypothesis
}

// buildProgress fills the progress line; the estimate is the median probe time times the probes left.
func buildProgress(sc *Scan, driverMs int64, now time.Time, pp PipelineProgress) Progress {
	p := Progress{
		ProbesDone: len(sc.ProbeMs), RunningMs: sc.RunningMs, DriverMs: driverMs,
		HypothesesLeft: pp.HypothesesLeft, CurrentPass: pp.CurrentPass, MaxPasses: pp.MaxPasses,
		Hypothesis: pp.Hypothesis, HypothesesCap: pp.HypothesesCap, HypothesesFound: pp.HypothesesFound,
		SlicesDone: pp.SlicesDone, SlicesTotal: pp.SlicesTotal, Slice: pp.Slice,
	}
	if sc.Stage != nil {
		p.Stage = *sc.Stage
	}
	if sc.Progress != nil {
		p.InputTokens, p.OutputTokens = sc.Progress.InputTokens, sc.Progress.OutputTokens
		p.LastResponseAt = sc.Progress.LastResponseAt
	}
	if sc.StartedOn != nil {
		end := now
		if sc.EndedOn != nil {
			end = *sc.EndedOn
		}
		p.ElapsedMs = end.Sub(*sc.StartedOn).Milliseconds()
	}
	if c := costOf(sc); c != nil {
		spent, limit := sc.CostUSD, c.cap
		p.CostUSD, p.CostCapUSD = &spent, &limit
	}
	if pp.ProbesLeft != nil && len(sc.ProbeMs) > 0 {
		est := median(sc.ProbeMs) * int64(*pp.ProbesLeft)
		p.EstimateMs = &est
	}
	return p
}

func median(xs []int64) int64 {
	s := slices.Clone(xs)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// saveProgress writes the progress line after a step; a failure is logged, never fatal.
func (r *Runner) saveProgress(ctx context.Context, sc *Scan, probe *time.Duration) {
	var pp PipelineProgress
	if r.PipelineProgress != nil {
		var err error
		if pp, err = r.PipelineProgress(ctx, sc); err != nil {
			r.Log.WithError(err).WithField("scan_id", sc.ID).Warn("could not read pipeline progress")
		}
	}
	if err := r.Store.SaveProgress(ctx, sc.ID, probe, pp); err != nil {
		r.Log.WithError(err).WithField("scan_id", sc.ID).Warn("could not save progress")
	}
}
