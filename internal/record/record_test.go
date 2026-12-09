package record

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixedNow() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC) }

func newRecord(t *testing.T) *Writer {
	t.Helper()
	w, err := Create(filepath.Join(t.TempDir(), "r"), map[string]any{"scanId": "s1"}, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"step.started", "model.exchange", "step.finished"} {
		if _, err := w.Append(typ, map[string]string{"k": typ}); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func TestReadVerifiesChain(t *testing.T) {
	w := newRecord(t)
	rec, err := Read(w.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Events) != 3 || rec.Header["format"] != Format {
		t.Fatalf("got %d events, header %v", len(rec.Events), rec.Header)
	}
}

func TestReadNamesTamperedEvent(t *testing.T) {
	w := newRecord(t)
	path := filepath.Join(w.Dir(), eventsFile)
	data, _ := os.ReadFile(path) //nolint:gosec // a file in the test's own temp folder
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), "model.exchange\"}", "model.exchangE\"}", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Read(w.Dir())
	if err == nil || !strings.Contains(err.Error(), "event 2") {
		t.Fatalf("want a broken chain at event 2, got %v", err)
	}
}

func TestReadRejectsDroppedTail(t *testing.T) {
	w := newRecord(t)
	path := filepath.Join(w.Dir(), eventsFile)
	data, _ := os.ReadFile(path) //nolint:gosec // a file in the test's own temp folder
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(path, []byte(strings.Join(lines[:2], "")), 0o600); err != nil { //nolint:gosec // a file in the test's own temp folder
		t.Fatal(err)
	}
	if _, err := Open(w.Dir(), fixedNow); err == nil {
		t.Fatal("a record missing its last two events must not open")
	}
}

func TestOpenRepairsTornLineAndResumes(t *testing.T) {
	w := newRecord(t)
	f, _ := os.OpenFile(filepath.Join(w.Dir(), eventsFile), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"seq":3,"type":"half`)
	_ = f.Close()
	w2, err := Open(w.Dir(), fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w2.Append("step.started", nil); err != nil {
		t.Fatal(err)
	}
	rec, err := Read(w.Dir())
	if err != nil || len(rec.Events) != 4 {
		t.Fatalf("got %v events, err %v", len(rec.Events), err)
	}
}

func TestOpenMovesHeadAfterCrashBeforeHeadWrite(t *testing.T) {
	w := newRecord(t)
	rec, _ := Read(w.Dir())
	// Point the head one event back, as if the process died after writing the line.
	if err := os.WriteFile(filepath.Join(w.Dir(), headFile), []byte(rec.Events[2].PrevHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(w.Dir(), fixedNow); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRefusesExistingFolder(t *testing.T) {
	w := newRecord(t)
	if _, err := Create(w.Dir(), map[string]any{}, fixedNow); err == nil {
		t.Fatal("want an error for an existing record folder")
	}
}
