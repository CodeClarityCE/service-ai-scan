package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
)

// folder answers tool calls from a real folder.
type folder struct{ srv *tools.Server }

func (f folder) Call(ctx context.Context, tool string, input json.RawMessage) tools.Response {
	return f.srv.Call(ctx, tools.Request{Tool: tool, Input: input, MaxBytes: 64 << 10})
}

func TestACitationWithSlightlyWrongLinesIsCorrected(t *testing.T) {
	var src []string
	for i := 1; i <= 60; i++ {
		src = append(src, fmt.Sprintf("  line(%d);", i))
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.ts"), []byte(strings.Join(src, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	quote := strings.Join(src[29:33], "\n") // lines 30 to 33
	for name, c := range map[string]struct {
		start, end int
		quote      string
		want       string
		flags      int
	}{
		"exact":           {30, 33, quote, "30-33", 0},
		"wider":           {25, 40, quote, "25-40", 0},
		"range too short": {30, 30, quote, "30-33", 0},
		"a little below":  {35, 36, quote, "30-33", 0},
		"a little above":  {21, 24, quote, "30-33", 0},
		"too far away":    {1, 4, quote, "1-4", 1},
		"not in the file": {30, 33, "drop(table);", "30-33", 1},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newEngine(nil, "")
			e.Tools = folder{&tools.Server{Root: dir}}
			st := &State{Findings: []Finding{{
				Key: "F1", Verdict: &Verdict{Verified: true, Accepted: true},
				Citations: []Citation{{File: "a.ts", StartLine: c.start, EndLine: c.end, Quote: c.quote}},
			}}}
			if err := e.checkCitations(context.Background(), st); err != nil {
				t.Fatal(err)
			}
			f := &st.Findings[0]
			if got := fmt.Sprintf("%d-%d", f.Citations[0].StartLine, f.Citations[0].EndLine); got != c.want || len(f.CitationFlags) != c.flags {
				t.Fatalf("lines %s with flags %v", got, f.CitationFlags)
			}
			if suggested := findingSuggestion(f) != nil; suggested != (c.flags == 0) {
				t.Fatalf("suggestion given: %v", suggested)
			}
		})
	}
}
