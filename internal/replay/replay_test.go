package replay

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/fixture"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
)

const records = "../../testdata/records"

func TestReplayReproducesEachFixtureRecord(t *testing.T) {
	for _, name := range fixture.Records {
		t.Run(name, func(t *testing.T) {
			rep, err := Run(context.Background(), filepath.Join(records, name), false)
			if err != nil {
				t.Fatalf("%v (run `make fixtures` after an intended change)", err)
			}
			if rep.Exchanges == 0 || rep.ToolCalls == 0 || rep.Checkpoints == 0 || len(rep.Drift) > 0 {
				t.Fatalf("report %+v", rep)
			}
		})
	}
}

// rewrite copies a record, changing the data of its first event of type eventType.
func rewrite(t *testing.T, src, eventType string, change func(map[string]any)) string {
	t.Helper()
	rec, err := record.Read(src)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "record")
	w, err := record.Create(dir, rec.Header, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	done := false
	for _, e := range rec.Events {
		var data map[string]any
		if err := json.Unmarshal(e.Data, &data); err != nil {
			t.Fatal(err)
		}
		if e.Type == eventType && !done {
			change(data)
			done = true
		}
		if _, err := w.Append(e.Type, data); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReplayFailsOnPromptDriftUnlessAllowed(t *testing.T) {
	dir := rewrite(t, filepath.Join(records, "companion"), "model.exchange", func(d map[string]any) {
		d["requestSha256"] = strings.Repeat("0", 64)
	})
	if _, err := Run(context.Background(), dir, false); !errors.Is(err, ErrDrift) || !strings.Contains(err.Error(), "P1 turn 1: the prompt differs") {
		t.Fatalf("want prompt drift, got %v", err)
	}
	rep, err := Run(context.Background(), dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Drift) != 1 {
		t.Fatalf("drift %v", rep.Drift)
	}
}

func TestReplayFailsOnToolSchemaDrift(t *testing.T) {
	dir := rewrite(t, filepath.Join(records, "companion"), "model.exchange", func(d map[string]any) {
		d["toolsSha256"] = strings.Repeat("0", 64)
	})
	if _, err := Run(context.Background(), dir, false); !errors.Is(err, ErrDrift) || !strings.Contains(err.Error(), "tool schema differs") {
		t.Fatalf("want tool schema drift, got %v", err)
	}
}

func TestReplayFailsWhenAResponseNoLongerLeadsToTheSameEvents(t *testing.T) {
	// The first triage answer now proposes no hypotheses, so the replay diverges.
	dir := rewrite(t, filepath.Join(records, "companion"), "checkpoint.answered", func(d map[string]any) {
		d["decision"].(map[string]any)["remove"] = []any{"S2"}
	})
	if _, err := Run(context.Background(), dir, false); err == nil {
		t.Fatal("a replay that does not match its record must fail")
	}
}
