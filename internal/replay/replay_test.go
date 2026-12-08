package replay

import (
	"context"
	"encoding/json"
	"errors"
	"os"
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

// withAbandonedAttempt copies a record with a cut-off attempt inserted before event at: a copy of
// the next n events, then the runner's step.abandoned naming where the attempt began.
func withAbandonedAttempt(t *testing.T, src string, at, n int, fromEvent bool) string {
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
	add := func(e record.Event) {
		var data any
		_ = json.Unmarshal(e.Data, &data)
		if _, err := w.Append(e.Type, data); err != nil {
			t.Fatal(err)
		}
	}
	for i, e := range rec.Events {
		if i == at {
			for _, c := range rec.Events[at : at+n] {
				add(c)
			}
			data := map[string]any{"seq": 3, "step": "triage", "attempt": 1}
			if fromEvent {
				data["fromEvent"] = at
			}
			if _, err := w.Append("step.abandoned", data); err != nil {
				t.Fatal(err)
			}
		}
		add(e)
	}
	return dir
}

func firstOf(t *testing.T, dir, eventType string) int {
	t.Helper()
	rec, err := record.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range rec.Events {
		if e.Type == eventType {
			return i
		}
	}
	t.Fatalf("no %s event", eventType)
	return 0
}

func TestReplaySkipsTheEventsOfAnAbandonedAttempt(t *testing.T) {
	src := filepath.Join(records, "companion")
	at := firstOf(t, src, "probe.started")
	dir := withAbandonedAttempt(t, src, at, 4, true)
	want, err := Run(context.Background(), src, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Run(context.Background(), dir, false)
	if err != nil {
		t.Fatalf("replay of a record with an abandoned attempt: %v", err)
	}
	if got.Exchanges != want.Exchanges || got.ToolCalls != want.ToolCalls {
		t.Fatalf("fed %+v, want %+v", got, want)
	}
}

func TestReplayRefusesAnAbandonedAttemptWithNoStart(t *testing.T) {
	src := filepath.Join(records, "companion")
	dir := withAbandonedAttempt(t, src, firstOf(t, src, "probe.started"), 1, false)
	if _, err := Run(context.Background(), dir, false); err == nil || !strings.Contains(err.Error(), "abandoned") {
		t.Fatalf("got %v", err)
	}
}

func TestReplayReproducesAScanStoppedAtACheckpoint(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "record")
	// Stopped at the findings checkpoint.
	if err := fixture.Write(context.Background(), "../../testdata/fixture-app", dir, 3, nil); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), dir, false)
	if err != nil {
		t.Fatalf("replay of a stopped scan: %v", err)
	}
	if rep.Checkpoints != 2 || rep.Exchanges == 0 {
		t.Fatalf("report %+v", rep)
	}
}

func TestReplayReproducesSkippedHypotheses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "record")
	// H1 is skipped during its second pass, H9 while it is queued.
	skipped := func(key string, passes int) (bool, error) { return (key == "H1" && passes >= 2) || key == "H9", nil }
	if err := fixture.Write(context.Background(), "../../testdata/fixture-app", dir, 0, skipped); err != nil {
		t.Fatal(err)
	}
	events, err := os.ReadFile(filepath.Join(dir, "events.jsonl")) //nolint:gosec // a record the test wrote
	if err != nil || strings.Count(string(events), `"reason":"user-skipped"`) != 2 {
		t.Fatalf("the record does not hold two skips: %v", err)
	}
	if _, err := Run(context.Background(), dir, false); err != nil {
		t.Fatalf("replay of a scan with skips: %v", err)
	}
}

func TestReplayRefusesAProbeCutShortByAStop(t *testing.T) {
	dir := rewrite(t, filepath.Join(records, "companion"), "probe.finished", func(d map[string]any) {
		d["outcome"] = "stopped"
	})
	if _, err := Run(context.Background(), dir, false); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Fatalf("got %v", err)
	}
}
