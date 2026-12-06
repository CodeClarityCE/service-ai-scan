package scan

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/CodeClarityCE/service-ai-scan/internal/source"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

const canary = "CANARY-7f3e9b1c-source-text"

type harness struct {
	runner *Runner
	store  *memStore
	scan   uuid.UUID
	queue  []Message
	logs   *bytes.Buffer
	fake   *model.Fake
}

// newHarness builds a runner over a checkout holding the canary, with a real tools server on a socket.
func newHarness(t *testing.T, replies func(model.Request, int) ([]model.Block, string)) *harness {
	t.Helper()
	org, project, analysis := uuid.New(), uuid.New(), uuid.New()
	download := t.TempDir()
	commit := "abc123"
	checkout := filepath.Join(download, org.String(), "projects", project.String(), commit)
	if err := os.MkdirAll(filepath.Join(checkout, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "src", "app.ts"), []byte("const secret = '"+canary+"';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	srv := &tools.Server{Root: source.Root(scratch)}
	sock := filepath.Join(t.TempDir(), "tools.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = srv.Serve(context.Background(), l) }()

	h := &harness{logs: &bytes.Buffer{}, fake: &model.Fake{Replies: replies}}
	logger := logrus.New()
	logger.SetOutput(h.logs)
	logger.SetFormatter(&logrus.JSONFormatter{})
	logger.SetLevel(logrus.DebugLevel)
	h.scan = uuid.New()
	h.store = &memStore{
		scans:    map[uuid.UUID]*Scan{h.scan: {ID: h.scan, OrganizationID: org, ProjectID: project, AnalysisID: &analysis, Mode: ModeCompanion, Status: StatusQueued}},
		analyses: map[uuid.UUID]*Analysis{analysis: {ID: analysis, Commit: &commit, Branch: "main", ProjectType: "GITHUB"}},
	}
	h.runner = &Runner{
		Store: h.store, Endpoint: h.fake, Tools: &tools.Client{Socket: sock, MaxBytes: 4096},
		RecordsDir: t.TempDir(), ScratchDir: scratch, DownloadPath: download,
		Publish: func(m Message) error { h.queue = append(h.queue, m); return nil },
		Log:     logger, Now: time.Now, Header: map[string]any{"service": map[string]string{"version": "test"}},
		MaxToolTurns: 5, ToolResultMaxBytes: 4096,
	}
	return h
}

// drain admits the scan and runs every published step.
func (h *harness) drain(t *testing.T) {
	t.Helper()
	if _, err := h.store.Admit(context.Background(), 1, h.runner.Publish); err != nil {
		t.Fatal(err)
	}
	for len(h.queue) > 0 {
		m := h.queue[0]
		h.queue = h.queue[1:]
		if err := h.runner.Handle(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
}

// readsTheSecret has the model read the file, then echo what it read.
func readsTheSecret(req model.Request, i int) ([]model.Block, string) {
	switch i {
	case 0:
		return []model.Block{{Type: model.BlockToolUse, ID: "c1", Name: "read_file", Input: []byte(`{"path":"src/app.ts"}`)}}, model.StopToolUse
	default:
		last := req.Messages[len(req.Messages)-1].Content[0].Content
		return []model.Block{{Type: model.BlockText, Text: "I read: " + last}}, model.StopEndTurn
	}
}

func TestFakeScanRunsToFinished(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.drain(t)
	s := h.store.scans[h.scan]
	if s.Status != StatusFinished || s.StepSeq != 4 {
		t.Fatalf("scan ended %s at seq %d", s.Status, s.StepSeq)
	}
	// Records sit under their organization, so a sweep can drop a whole organization.
	rec, err := record.Read(filepath.Join(h.runner.RecordsDir, s.OrganizationID.String(), h.scan.String(), "record"))
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range rec.Events {
		types = append(types, e.Type)
	}
	want := "probe.started model.exchange tool.call model.exchange probe.finished scan.finished"
	if strings.Join(types, " ") != want {
		t.Fatalf("events %v", types)
	}
	if rec.Header["sourceState"].(map[string]any)["archiveSha256"] != *s.SourceSHA256 {
		t.Fatal("record header must pin the archive sha256")
	}
	// The tool result reached the model wrapped as data.
	sent := h.fake.Requests()[1].Messages[2].Content[0].Content
	if !strings.Contains(sent, canary) || !strings.HasPrefix(sent, "<<<PROJECT DATA ") {
		t.Fatalf("tool result sent as %q", sent)
	}
}

func TestLogsNeverHoldSource(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.drain(t)
	if h.logs.Len() == 0 {
		t.Fatal("expected logs")
	}
	if strings.Contains(h.logs.String(), canary) {
		t.Fatalf("source text reached the logs:\n%s", h.logs.String())
	}
}

func TestMissingCheckoutFailsWithRunAnalysisFirst(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.runner.DownloadPath = t.TempDir()
	h.drain(t)
	s := h.store.scans[h.scan]
	if s.Status != StatusFailed || *s.FailureReason != ErrRunAnalysisFirst.msg {
		t.Fatalf("got %s %v", s.Status, s.FailureReason)
	}
}

func TestStaleMessageIsDropped(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.drain(t)
	if err := h.runner.Handle(context.Background(), Message{ScanID: h.scan, Seq: 2}); err != nil {
		t.Fatal(err)
	}
	if len(h.fake.Requests()) != 2 {
		t.Fatal("a stale message must not run a step again")
	}
}

func TestToolsDownFailsTheScan(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	h.runner.Tools = &tools.Client{Socket: filepath.Join(t.TempDir(), "none.sock"), MaxBytes: 4096}
	h.drain(t)
	if s := h.store.scans[h.scan]; s.Status != StatusFailed || !strings.Contains(*s.FailureReason, "tools container") {
		t.Fatalf("got %s %v", s.Status, s.FailureReason)
	}
}

func TestProbeStopsAtTurnLimit(t *testing.T) {
	h := newHarness(t, func(model.Request, int) ([]model.Block, string) {
		return []model.Block{{Type: model.BlockToolUse, ID: "c", Name: "list_directory", Input: []byte(`{"path":"."}`)}}, model.StopToolUse
	})
	h.drain(t)
	if n := len(h.fake.Requests()); n != 5 {
		t.Fatalf("got %d model turns, want 5", n)
	}
	if h.store.scans[h.scan].Status != StatusFinished {
		t.Fatal("a probe at its turn limit still ends")
	}
}

// quietLogs fails when a log line is a warning or worse.
func quietLogs(t *testing.T, logs string) {
	t.Helper()
	for _, l := range []string{`"level":"warning"`, `"level":"error"`} {
		if strings.Contains(logs, l) {
			t.Fatalf("expected no warnings or errors, got:\n%s", logs)
		}
	}
}

func TestStepEndsQuietlyWhenScanIsDeletedMidProbe(t *testing.T) {
	var h *harness
	h = newHarness(t, func(req model.Request, i int) ([]model.Block, string) {
		// The project is deleted while the model is thinking.
		h.store.remove(h.scan)
		return readsTheSecret(req, i)
	})
	org := h.store.scans[h.scan].OrganizationID
	h.drain(t)
	if len(h.fake.Requests()) != 1 {
		t.Fatalf("got %d model turns after the scan was deleted", len(h.fake.Requests()))
	}
	rec, err := record.Read(filepath.Join(h.runner.RecordsDir, org.String(), h.scan.String(), "record"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(rec.Events); n != 1 || rec.Events[0].Type != "probe.started" {
		t.Fatalf("record got writes after the scan was deleted: %v", rec.Events)
	}
	quietLogs(t, h.logs.String())
}

func TestStepEndsQuietlyWhenScanIsDeletedBeforeItRuns(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	if _, err := h.store.Admit(context.Background(), 1, h.runner.Publish); err != nil {
		t.Fatal(err)
	}
	h.store.remove(h.scan)
	h.drain(t)
	entries, _ := os.ReadDir(h.runner.RecordsDir)
	if len(entries) != 0 {
		t.Fatalf("a deleted scan got a records folder: %v", entries)
	}
	quietLogs(t, h.logs.String())
}

func TestFailingStepEndsQuietlyWhenScanIsDeleted(t *testing.T) {
	var h *harness
	h = newHarness(t, func(model.Request, int) ([]model.Block, string) {
		// The endpoint errors after the project was deleted.
		h.store.remove(h.scan)
		return nil, ""
	})
	org := h.store.scans[h.scan].OrganizationID
	h.drain(t)
	rec, err := record.Read(filepath.Join(h.runner.RecordsDir, org.String(), h.scan.String(), "record"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(rec.Events); n != 1 {
		t.Fatalf("record got writes after the scan was deleted: %v", rec.Events)
	}
	quietLogs(t, h.logs.String())
}
