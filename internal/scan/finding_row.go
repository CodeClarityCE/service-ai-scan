package scan

import (
	"strings"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
)

// Verifier verdicts stored in ai_scan_finding.verdict; no verdict is NULL.
const (
	VerdictAccepted = "accepted"
	VerdictRefuted  = "refuted"
)

// findingVerdict is the verdict column: accepted, refuted, or empty when the verifier gave none.
func findingVerdict(f *pipeline.Finding) string {
	switch {
	case f.Verdict == nil || !f.Verdict.Verified:
		return ""
	case f.Verdict.Accepted:
		return VerdictAccepted
	}
	return VerdictRefuted
}

// findingDetail is ai_scan_finding.detail as the API reads it.
type findingDetail struct {
	Explanation  *string          `json:"explanation"`
	SourceToSink []detailStep     `json:"source_to_sink"`
	Citations    []detailCitation `json:"citations"`
	Verifier     *detailVerifier  `json:"verifier"`
	Advice       *pipeline.Advice `json:"advice"`
	Overlap      []detailOverlap  `json:"overlap"`
	Pass         *int             `json:"pass"`
}

type detailStep struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Note string `json:"note"`
}

type detailCitation struct {
	File      string   `json:"file"`
	StartLine int      `json:"start_line"`
	EndLine   int      `json:"end_line"`
	Lines     []string `json:"lines"`
	Flag      *string  `json:"flag"`
}

type detailVerifier struct {
	Summary string  `json:"summary"`
	Reason  string  `json:"reason"`
	Probe   *string `json:"probe"`
}

type detailOverlap struct {
	Key string `json:"key"`
	By  string `json:"by"`
}

// What each citation check flag means to a reader.
var flagWords = map[string]string{
	"quote-mismatch":     "quoted lines not found",
	"lines-out-of-range": "lines out of range",
	"missing-file":       "file not found",
}

func newFindingDetail(f *pipeline.Finding) findingDetail {
	d := findingDetail{
		Explanation:  nullStr(f.Explanation),
		SourceToSink: []detailStep{},
		Citations:    []detailCitation{},
		Overlap:      []detailOverlap{},
		Pass:         nullInt(f.Pass),
	}
	// The verifier's path, when it confirmed one, replaces the probe's.
	path := f.SourceToSink
	if f.Verdict != nil && len(f.Verdict.SourceToSink) > 0 {
		path = f.Verdict.SourceToSink
	}
	for _, l := range path {
		d.SourceToSink = append(d.SourceToSink, detailStep{File: l.File, Line: l.Line, Note: l.Description})
	}
	flags := map[int][]string{}
	for _, cf := range f.CitationFlags {
		w, ok := flagWords[cf.Flag]
		if !ok {
			w = cf.Flag
		}
		flags[cf.Citation] = append(flags[cf.Citation], w)
	}
	for i, c := range f.Citations {
		d.Citations = append(d.Citations, detailCitation{
			File: c.File, StartLine: c.StartLine, EndLine: c.EndLine,
			Lines: strings.Split(c.Quote, "\n"), Flag: nullStr(strings.Join(flags[i], "; ")),
		})
	}
	if v := f.Verdict; v != nil {
		d.Verifier = &detailVerifier{Summary: v.Summary, Reason: v.Reason, Probe: nullStr(v.Probe)}
		d.Advice = v.Advice
	}
	for _, o := range f.Overlap {
		by := "model"
		if o.Rule {
			by = "rule"
		}
		d.Overlap = append(d.Overlap, detailOverlap{Key: o.With, By: by})
	}
	return d
}

// Review states a findings checkpoint answer sets.
var checkpointReviews = map[string]struct {
	state string
	note  *string
}{
	"accepted": {state: "confirmed"},
	"rejected": {state: "false_positive", note: ptr("rejected at the findings checkpoint")},
}

func ptr(s string) *string { return &s }
