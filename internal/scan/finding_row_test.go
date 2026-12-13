package scan

import (
	"encoding/json"
	"testing"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
)

func TestFindingDetailKeepsOverlapsQuotesAndAnUnverifiedVerifier(t *testing.T) {
	f := pipeline.Finding{
		SourceToSink: []pipeline.Location{{File: "a.ts", Line: 3, Description: "input"}},
		Citations: []pipeline.Citation{
			{File: "a.ts", StartLine: 3, EndLine: 4, Quote: "const x = req.query.x;\nrun(x);"},
			{File: "b.ts", StartLine: 90, EndLine: 91, Quote: "gone"},
		},
		CitationFlags: []pipeline.CitationFlag{
			{Citation: 1, Flag: "lines-out-of-range"}, {Citation: 1, Flag: "quote-mismatch"},
		},
		Overlap: []pipeline.Overlap{{With: "F2", Rule: true}, {With: "F3"}},
		Verdict: &pipeline.Verdict{Summary: "Not verified: the scan stopped before its verifier probe.", Reason: "not verified: the scan stopped"},
	}
	got, _ := json.Marshal(newFindingDetail(&f))
	want := `{"explanation":null,` +
		`"source_to_sink":[{"file":"a.ts","line":3,"note":"input"}],` +
		`"citations":[{"file":"a.ts","start_line":3,"end_line":4,"lines":["const x = req.query.x;","run(x);"],"flag":null},` +
		`{"file":"b.ts","start_line":90,"end_line":91,"lines":["gone"],"flag":"lines out of range; quoted lines not found"}],` +
		`"verifier":{"summary":"Not verified: the scan stopped before its verifier probe.","reason":"not verified: the scan stopped","probe":null},"advice":null,` +
		`"overlap":[{"key":"F2","by":"rule"},{"key":"F3","by":"model"}],"pass":null}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if v := findingVerdict(&f); v != "" {
		t.Fatalf("an unverified finding has verdict %q", v)
	}
}
