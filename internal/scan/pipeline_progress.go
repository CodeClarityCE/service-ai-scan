package scan

import (
	"context"
	"slices"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
)

// PipelineCounts reads the progress counts from the scan's pipeline state; set it as
// Runner.PipelineProgress.
func PipelineCounts(_ context.Context, sc *Scan) (PipelineProgress, error) {
	st, err := loadState(sc)
	if err != nil || st == nil {
		return PipelineProgress{}, err
	}
	c := pipeline.CountsOf(st)
	pp := PipelineProgress{HypothesesLeft: &c.HypothesesLeft, MaxPasses: &c.PassMax, ProbesLeft: &c.ProbesLeft}
	found := len(st.Hypotheses)
	pp.HypothesesFound = &found
	if !st.Picked {
		limit := pipeline.MaxHypotheses
		pp.HypothesesLeft, pp.HypothesesCap = nil, &limit
		addTriage(&pp, st)
	}
	if c.Pass > 0 {
		pp.CurrentPass = &c.Pass
	}
	if st.Iteration != nil {
		for _, hy := range st.Hypotheses {
			if hy.Key == st.Iteration.Hypothesis {
				pp.Hypothesis = &ProgressHypothesis{Key: hy.Key, Summary: hy.Summary}
			}
		}
	}
	return pp, nil
}

// addTriage sets how many slices are triaged and which comes next; nothing before recon gave slices.
func addTriage(pp *PipelineProgress, st *pipeline.State) {
	done, total := 0, 0
	for _, s := range st.Slices {
		if !s.Active() {
			continue
		}
		total++
		if slices.Contains(st.Triaged, s.Key) {
			done++
		} else if pp.Slice == nil {
			pp.Slice = &ProgressSlice{Key: s.Key, Title: s.Title}
		}
	}
	if total > 0 {
		pp.SlicesDone, pp.SlicesTotal = &done, &total
	}
}
