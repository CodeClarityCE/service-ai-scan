package scan

import (
	"context"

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
