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

	"github.com/CodeClarityCE/service-ai-scan/internal/fixture"
	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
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
	// decide answers checkpoints during drain; nil leaves the scan waiting.
	decide func(pipeline.View) pipeline.Decision
}

// newHarness builds a runner over a checkout holding the canary, with a real tools server on a socket.
func newHarness(t *testing.T, replies func(model.Request, int) ([]model.Block, string)) *harness {
	t.Helper()
	org, project, analysis := uuid.New(), uuid.New(), uuid.New()
	download := t.TempDir()
	commit := "abc123"
	checkout := filepath.Join(download, org.String(), "projects", project.String(), commit)
	if err := os.MkdirAll(filepath.Join(checkout, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, "src", "app.ts"), []byte("const secret = '"+canary+"';\n"), 0o600); err != nil {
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
	}
	return h
}

// drain admits the scan and runs every published step.
func (h *harness) drain(t *testing.T) {
	t.Helper()
	if _, err := h.store.Admit(context.Background(), 1, nil, h.runner.Publish); err != nil {
		t.Fatal(err)
	}
	for {
		for len(h.queue) > 0 {
			m := h.queue[0]
			h.queue = h.queue[1:]
			if err := h.runner.Handle(context.Background(), m); err != nil {
				t.Fatal(err)
			}
		}
		cp := h.store.waiting
		if h.decide == nil || cp == nil {
			return
		}
		if err := h.store.answer(h.scan, h.decide(cp.View), h.runner.Publish); err != nil {
			t.Fatal(err)
		}
	}
}

// newFixtureHarness scans a copy of testdata/fixture-app, with the canary planted in its server file,
// on the scripted fake endpoint; the scripted person answers every checkpoint.
func newFixtureHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, fixture.Script)
	sc := h.store.scans[h.scan]
	a := h.store.analyses[*sc.AnalysisID]
	checkout := filepath.Join(h.runner.DownloadPath, sc.OrganizationID.String(), "projects", sc.ProjectID.String(), *a.Commit)
	if err := os.RemoveAll(checkout); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(checkout, os.DirFS("../../testdata/fixture-app")); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(checkout, "src", "server.ts"), os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // a file in the test's own temp folder
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("// " + canary + "\n")
	_ = f.Close()
	h.runner.Tools = fixture.Tools{Next: h.runner.Tools}
	d := &fixture.Driver{}
	h.decide = d.Decide
	return h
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

func TestLogsNeverHoldSource(t *testing.T) {
	h := newFixtureHarness(t)
	h.drain(t)
	if h.store.scans[h.scan].Status != StatusFinished {
		t.Fatalf("scan ended %s", h.store.scans[h.scan].Status)
	}
	// The model read the canary, so it is in the record but must not be in the logs.
	sent := false
	for _, r := range h.fake.Requests() {
		for _, m := range r.Messages {
			for _, c := range m.Content {
				sent = sent || strings.Contains(c.Content, canary)
			}
		}
	}
	if !sent {
		t.Fatal("the canary never reached the model, so the test proves nothing")
	}
	if strings.Contains(h.logs.String(), canary) {
		t.Fatalf("source text reached the logs:\n%s", h.logs.String())
	}
}

func TestABranchAnalysisRecordsTheCommitOfItsCheckout(t *testing.T) {
	h := newFixtureHarness(t)
	sc := h.store.scans[h.scan]
	a := h.store.analyses[*sc.AnalysisID]
	projects := filepath.Join(h.runner.DownloadPath, sc.OrganizationID.String(), "projects", sc.ProjectID.String())
	if err := os.Rename(filepath.Join(projects, *a.Commit), filepath.Join(projects, a.Branch)); err != nil {
		t.Fatal(err)
	}
	a.Commit = nil
	want := strings.Repeat("c", 40)
	if err := os.MkdirAll(filepath.Join(projects, a.Branch, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projects, a.Branch, ".git", "HEAD"), []byte(want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.drain(t)
	if sc.SourceCommit == nil || *sc.SourceCommit != want {
		t.Fatalf("source commit %v", sc.SourceCommit)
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
	h := newFixtureHarness(t)
	h.drain(t)
	n := len(h.fake.Requests())
	if err := h.runner.Handle(context.Background(), Message{ScanID: h.scan, Seq: 2}); err != nil {
		t.Fatal(err)
	}
	if len(h.fake.Requests()) != n {
		t.Fatal("a stale message must not run a step again")
	}
}

func TestToolsDownFailsTheScan(t *testing.T) {
	h := newFixtureHarness(t)
	h.runner.Tools = fixture.Tools{Next: &tools.Client{Socket: filepath.Join(t.TempDir(), "none.sock"), MaxBytes: 4096}}
	h.drain(t)
	if s := h.store.scans[h.scan]; s.Status != StatusFailed || !strings.Contains(*s.FailureReason, "tools container") {
		t.Fatalf("got %s %v", s.Status, s.FailureReason)
	}
}

func TestReconHas35TurnsAndOnlyTheReportToolOnTheLast(t *testing.T) {
	h := newHarness(t, func(model.Request, int) ([]model.Block, string) {
		return []model.Block{{Type: model.BlockToolUse, ID: "c", Name: "list_directory", Input: []byte(`{"path":"."}`)}}, model.StopToolUse
	})
	h.drain(t)
	reqs := h.fake.Requests()
	if len(reqs) != 35 {
		t.Fatalf("got %d model turns, want 35", len(reqs))
	}
	last := reqs[34]
	if len(last.Tools) != 1 || last.Tools[0].Name != pipeline.ToolSlices {
		t.Fatalf("last turn offered %v", last.Tools)
	}
	note := last.Messages[len(last.Messages)-1].Content
	if !strings.Contains(note[len(note)-1].Text, "This is your last turn") {
		t.Fatal("the model must be told it is on its last turn")
	}
	if !strings.Contains(reqs[0].Messages[0].Content[1].Text, "You have 35 tool turns left") {
		t.Fatalf("the model must be told its turns: %q", reqs[0].Messages[0].Content[1].Text)
	}
	// A recon that never reports leaves no slices and waits at the recon checkpoint.
	if s := h.store.scans[h.scan]; s.Status != StatusWaitingForUser || h.store.waiting.Kind != pipeline.CheckpointRecon {
		t.Fatalf("scan is %s", s.Status)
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
	if last := rec.Events[len(rec.Events)-1]; last.Type != "probe.started" {
		t.Fatalf("record got writes after the scan was deleted: %v", rec.Events)
	}
	quietLogs(t, h.logs.String())
}

func TestStepEndsQuietlyWhenScanIsDeletedBeforeItRuns(t *testing.T) {
	h := newHarness(t, readsTheSecret)
	if _, err := h.store.Admit(context.Background(), 1, nil, h.runner.Publish); err != nil {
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
	if last := rec.Events[len(rec.Events)-1]; last.Type != "probe.started" {
		t.Fatalf("record got writes after the scan was deleted: %v", rec.Events)
	}
	quietLogs(t, h.logs.String())
}
