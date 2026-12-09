package scan

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/sirupsen/logrus"
)

// clock is a test time source that moves only when told.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// dbHarness is the runner harness over the Postgres store and a controlled clock.
type dbHarness struct {
	*harness
	db    *DBStore
	clock *clock
}

func newDBHarness(t *testing.T, replies func(*dbHarness, model.Request, int) ([]model.Block, string)) *dbHarness {
	t.Helper()
	d := &dbHarness{clock: &clock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}}
	d.harness = newHarness(t, func(req model.Request, i int) ([]model.Block, string) { return replies(d, req, i) })
	d.db = testStore(t)
	d.db.Now = d.clock.Now
	d.runner.Store = d.db
	d.runner.Now = d.clock.Now
	mem := d.store.scans[d.scan]
	a := d.store.analyses[*mem.AnalysisID]
	exec := func(q string, args ...any) {
		if _, err := d.db.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO project (id, type) VALUES (?, ?)`, mem.ProjectID, a.ProjectType)
	exec(`INSERT INTO analysis (id, "projectId", branch, commit_hash) VALUES (?, ?, ?, ?)`, a.ID, mem.ProjectID, a.Branch, *a.Commit)
	exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId", "analysisId") VALUES (?, 'companion', 'queued', ?, ?, ?, ?)`,
		d.scan, d.clock.Now(), mem.OrganizationID, mem.ProjectID, a.ID)
	return d
}

func (d *dbHarness) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := d.db.DB.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

func (d *dbHarness) get(t *testing.T) *Scan {
	t.Helper()
	sc, err := d.db.Get(context.Background(), d.scan)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// admit starts the scan, putting its first step message on the queue.
func (d *dbHarness) admit(t *testing.T) {
	t.Helper()
	if _, err := d.db.Admit(context.Background(), 1, nil, d.runner.Publish); err != nil {
		t.Fatal(err)
	}
}

// step handles the next queued message.
func (d *dbHarness) step(t *testing.T) {
	t.Helper()
	if len(d.queue) == 0 {
		t.Fatal("no step message queued")
	}
	m := d.queue[0]
	d.queue = d.queue[1:]
	if err := d.runner.Handle(context.Background(), m); err != nil {
		t.Fatal(err)
	}
}

func (d *dbHarness) run(t *testing.T) {
	t.Helper()
	for len(d.queue) > 0 {
		d.step(t)
	}
}

func (d *dbHarness) events(t *testing.T) []string {
	t.Helper()
	rec, err := record.Read(filepath.Join(ScanDir(d.runner.RecordsDir, d.get(t).OrganizationID, d.scan), "record"))
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range rec.Events {
		types = append(types, e.Type)
	}
	return types
}

// listForever has the model list the root on every turn, so a probe never ends on its own.
func listForever(*dbHarness, model.Request, int) ([]model.Block, string) {
	return []model.Block{{Type: model.BlockToolUse, ID: "c", Name: "list_directory", Input: []byte(`{"path":"."}`)}}, model.StopToolUse
}

// requestStop does what the API does to stop a running scan.
func (d *dbHarness) requestStop(t *testing.T) {
	t.Helper()
	d.exec(t, `UPDATE ai_scan SET stop_requested = true, stop_reason = 'Stopped by a user.' WHERE id = ?`, d.scan)
}

func TestStopWhileRunningEndsTheProbeThenWrapsUp(t *testing.T) {
	d := newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if i == 1 {
			d.requestStop(t)
		}
		return listForever(d, req, i)
	})
	wrapped := 0
	d.runner.WrapUp = func(context.Context, *Scan, logrus.FieldLogger) error { wrapped++; return nil }
	d.admit(t)
	d.run(t)

	if n := len(d.fake.Requests()); n != 2 {
		t.Fatalf("the probe ran %d model turns, want it cut after the turn that saw the stop", n)
	}
	sc := d.get(t)
	if sc.Status != StatusStopped || sc.EndedOn == nil || *sc.StopReason != "Stopped by a user." {
		t.Fatalf("scan ended %s, reason %v", sc.Status, sc.StopReason)
	}
	if wrapped != 1 {
		t.Fatalf("wrap-up ran %d times", wrapped)
	}
	got := strings.Join(d.events(t), " ")
	if !strings.HasSuffix(got, "model.exchange probe.finished scan.stopped") {
		t.Fatalf("events %s", got)
	}
}

// stopWaiting does what the API does to stop a scan waiting at a checkpoint, then publishes the stop step.
func (d *dbHarness) stopWaiting(t *testing.T) {
	t.Helper()
	sc := d.get(t)
	d.exec(t, `UPDATE ai_scan SET status = 'running', step_seq = step_seq + 1, next_step = '{"kind":"stop"}', stage = 'stop',
		stop_requested = true, stop_reason = 'Stopped by a user.', heartbeat_at = ?, step_attempt = 0
		WHERE id = ? AND status = 'waiting_for_user' AND step_seq = ?`, d.clock.Now(), d.scan, sc.StepSeq)
	d.queue = append(d.queue, Message{ScanID: d.scan, Seq: sc.StepSeq + 1})
}

func TestStopWhileWaitingWrapsUpAtOnce(t *testing.T) {
	d := newDBHarness(t, listForever)
	wrapped := 0
	d.runner.WrapUp = func(context.Context, *Scan, logrus.FieldLogger) error { wrapped++; return nil }
	d.admit(t)
	d.step(t) // snapshot
	// A checkpoint leaves the scan waiting with no step queued.
	d.exec(t, `UPDATE ai_scan SET status = 'waiting_for_user', next_step = NULL WHERE id = ?`, d.scan)
	d.queue = nil
	d.clock.Add(72 * time.Hour)

	d.stopWaiting(t)
	d.run(t)

	sc := d.get(t)
	if sc.Status != StatusStopped || wrapped != 1 || len(d.fake.Requests()) != 0 {
		t.Fatalf("scan %s, wrap-ups %d, model turns %d", sc.Status, wrapped, len(d.fake.Requests()))
	}
	if sc.RunningMs >= time.Hour.Milliseconds() {
		t.Fatalf("waiting counted as running: %d ms", sc.RunningMs)
	}
	if got := d.events(t); got[len(got)-1] != "scan.stopped" {
		t.Fatalf("events %v", got)
	}
}

func TestStopBeforeTheFirstStepEndsWithoutRunningIt(t *testing.T) {
	d := newDBHarness(t, listForever)
	d.admit(t)
	d.requestStop(t)
	d.run(t)
	if sc := d.get(t); sc.Status != StatusStopped || sc.SourceSHA256 != nil {
		t.Fatalf("scan %s, source %v", sc.Status, sc.SourceSHA256)
	}
}

func TestTimeCapStopsAScanAfter48HoursOfRunning(t *testing.T) {
	d := newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		d.clock.Add(time.Second)
		return listForever(d, req, i)
	})
	d.admit(t)
	d.step(t) // snapshot
	d.exec(t, `UPDATE ai_scan SET running_ms = ? WHERE id = ?`, MaxRunning.Milliseconds()-1500, d.scan)
	d.run(t)

	if n := len(d.fake.Requests()); n != 2 {
		t.Fatalf("ran %d model turns, want the probe cut once the cap passed", n)
	}
	sc := d.get(t)
	if sc.Status != StatusStopped || sc.StopReason == nil || *sc.StopReason != ReasonTimeCap {
		t.Fatalf("scan %s, reason %v", sc.Status, sc.StopReason)
	}
}

func TestTimeCapIsCheckedBeforeAStepStarts(t *testing.T) {
	d := newDBHarness(t, listForever)
	d.admit(t)
	d.step(t) // snapshot
	d.exec(t, `UPDATE ai_scan SET running_ms = ? WHERE id = ?`, MaxRunning.Milliseconds(), d.scan)
	d.run(t)
	if sc := d.get(t); sc.Status != StatusStopped || *sc.StopReason != ReasonTimeCap || len(d.fake.Requests()) != 0 {
		t.Fatalf("scan %s, reason %v, turns %d", sc.Status, sc.StopReason, len(d.fake.Requests()))
	}
}

// twoTurns lists the root, then reports no slices, so recon ends at its checkpoint.
func twoTurns(_ *dbHarness, req model.Request, _ int) ([]model.Block, string) {
	last := req.Messages[len(req.Messages)-1]
	for _, b := range last.Content {
		if b.Type == model.BlockToolResult {
			return []model.Block{{Type: model.BlockToolUse, ID: "r", Name: pipeline.ToolSlices,
				Input: []byte(`{"slices":[],"inventory":[],"observations":[]}`)}}, model.StopToolUse
		}
	}
	return []model.Block{{Type: model.BlockToolUse, ID: "c", Name: "list_directory", Input: []byte(`{"path":"."}`)}}, model.StopToolUse
}

// reconStart is what recon records before its probe: the edge scan (refused without Semgrep).
const reconStart = "tool.call recon.edge-scan "

func (d *dbHarness) reaper() *HeartbeatReaper {
	return &HeartbeatReaper{Store: d.db, Publish: d.runner.Publish, Log: d.runner.Log, Now: d.clock.Now}
}

// crashOnce kills the handling goroutine on the given model turn, the first time only, as a crash would.
func crashOnce(turn int, then func(*dbHarness, model.Request, int) ([]model.Block, string)) func(*dbHarness, model.Request, int) ([]model.Block, string) {
	crashed := false
	return func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if i == turn && !crashed {
			crashed = true
			runtime.Goexit()
		}
		return then(d, req, i)
	}
}

// stepInGoroutine handles the next message where a crash cannot take the test down.
func (d *dbHarness) stepInGoroutine(t *testing.T) {
	t.Helper()
	m := d.queue[0]
	d.queue = d.queue[1:]
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = d.runner.Handle(context.Background(), m)
	}()
	<-done
}

func TestRestartMidProbeResumesFromTheProbeStart(t *testing.T) {
	d := newDBHarness(t, crashOnce(1, twoTurns))
	d.admit(t)
	d.step(t)            // snapshot
	d.stepInGoroutine(t) // the probe dies after its first turn
	if sc := d.get(t); sc.Status != StatusRunning || len(d.queue) != 0 {
		t.Fatalf("scan %s with %d messages after the crash", sc.Status, len(d.queue))
	}

	// Within ten minutes the step is left alone.
	d.clock.Add(StaleAfter - time.Second)
	d.reaper().Once(context.Background())
	if len(d.queue) != 0 {
		t.Fatal("a fresh heartbeat must not be republished")
	}
	d.clock.Add(2 * time.Second)
	d.reaper().Once(context.Background())
	d.reaper().Once(context.Background())
	if len(d.queue) != 1 {
		t.Fatalf("want the stale step republished once, got %d messages", len(d.queue))
	}
	d.run(t)

	if sc := d.get(t); sc.Status != StatusWaitingForUser {
		t.Fatalf("scan ended %s", sc.Status)
	}
	want := reconStart + "probe.started model.exchange tool.call step.abandoned " +
		reconStart + "probe.started model.exchange tool.call model.exchange probe.finished recon.coverage checkpoint.waiting"
	if got := strings.Join(d.events(t), " "); got != want {
		t.Fatalf("events\n got %s\nwant %s", got, want)
	}
	// The marker says where the cut-off attempt began (the record's first event), for replay.
	if from := d.eventData(t, "step.abandoned")["fromEvent"]; from != float64(0) {
		t.Fatalf("step.abandoned fromEvent %v", from)
	}
	// The rerun takes a new probe id; the abandoned one stays the cut-off attempt's.
	if ids := d.probeIDs(t); len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("probe ids %v", ids)
	}
}

// eventData is the data of the record's first event of a type.
func (d *dbHarness) eventData(t *testing.T, eventType string) map[string]any {
	t.Helper()
	rec, err := record.Read(filepath.Join(ScanDir(d.runner.RecordsDir, d.get(t).OrganizationID, d.scan), "record"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rec.Events {
		if e.Type == eventType {
			var m map[string]any
			_ = json.Unmarshal(e.Data, &m)
			return m
		}
	}
	return nil
}

// probeIDs lists the id of each probe.started event in the record.
func (d *dbHarness) probeIDs(t *testing.T) []string {
	t.Helper()
	rec, err := record.Read(filepath.Join(ScanDir(d.runner.RecordsDir, d.get(t).OrganizationID, d.scan), "record"))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range rec.Events {
		if e.Type == "probe.started" {
			var p struct {
				ProbeID string `json:"probeId"`
			}
			_ = json.Unmarshal(e.Data, &p)
			ids = append(ids, p.ProbeID)
		}
	}
	return ids
}

func TestDuplicateMessageIsDroppedWhileTheStepIsAlive(t *testing.T) {
	var d *dbHarness
	duplicated := false
	d = newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if !duplicated {
			duplicated = true
			sc := d.get(t)
			if err := d.runner.Handle(context.Background(), Message{ScanID: d.scan, Seq: sc.StepSeq}); err != nil {
				t.Error(err)
			}
		}
		return twoTurns(d, req, i)
	})
	d.admit(t)
	d.step(t) // snapshot
	d.run(t)
	if n := len(d.fake.Requests()); n != 2 {
		t.Fatalf("got %d model turns; the duplicate must not run the probe again", n)
	}
	if sc := d.get(t); sc.Status != StatusWaitingForUser {
		t.Fatalf("scan ended %s", sc.Status)
	}
}

func TestWorkerWhoseStepWasTakenOverWritesNothingMore(t *testing.T) {
	d := newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if i == 1 {
			// The reaper gave the step to another worker while this one was stuck.
			d.clock.Add(StaleAfter + time.Second)
			sc := d.get(t)
			if _, err := d.db.Claim(context.Background(), d.scan, sc.StepSeq, d.clock.Now().Add(-StaleAfter)); err != nil {
				t.Error(err)
			}
		}
		return listForever(d, req, i)
	})
	d.admit(t)
	d.step(t) // snapshot
	before := d.get(t).StepSeq
	d.run(t)
	sc := d.get(t)
	if sc.Status != StatusRunning || sc.StepSeq != before || len(d.fake.Requests()) != 2 {
		t.Fatalf("scan %s at seq %d after %d turns", sc.Status, sc.StepSeq, len(d.fake.Requests()))
	}
	if got := strings.Join(d.events(t), " "); got != reconStart+"probe.started model.exchange tool.call" {
		t.Fatalf("the superseded worker kept writing: %s", got)
	}
}

func TestDeletedScanEndsTheStepQuietly(t *testing.T) {
	d := newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		if i == 0 {
			d.exec(t, `DELETE FROM ai_scan WHERE id = ?`, d.scan)
		}
		return listForever(d, req, i)
	})
	d.admit(t)
	d.step(t) // snapshot
	d.run(t)
	if n := len(d.fake.Requests()); n != 1 {
		t.Fatalf("got %d model turns after the scan was deleted", n)
	}
}

func TestProgressIsKeptOnTheScanRowAfterEachStep(t *testing.T) {
	d := newDBHarness(t, func(d *dbHarness, req model.Request, i int) ([]model.Block, string) {
		d.clock.Add(2 * time.Second)
		return twoTurns(d, req, i)
	})
	ints := func(n int) *int { return &n }
	d.runner.PipelineProgress = func(context.Context, *Scan) (PipelineProgress, error) {
		return PipelineProgress{HypothesesLeft: ints(3), CurrentPass: ints(1), MaxPasses: ints(3), ProbesLeft: ints(5)}, nil
	}
	d.admit(t)
	d.step(t) // snapshot
	start := d.clock.Now()
	// Two earlier probes, and a checkpoint answered after an hour.
	d.exec(t, `UPDATE ai_scan SET probe_ms = '[1000, 3000]' WHERE id = ?`, d.scan)
	d.exec(t, `INSERT INTO ai_scan_checkpoint (seq, kind, status, view, created_on, answered_on, "scanId") VALUES (1, 'recon', 'answered', '{}', ?, ?, ?)`,
		start.Add(-2*time.Hour), start.Add(-time.Hour), d.scan)
	d.step(t) // a probe of two turns, 4 s

	p := d.get(t).Progress
	if p == nil {
		t.Fatal("no progress on the scan row")
	}
	last := start.Add(4 * time.Second)
	want := Progress{
		LastResponseAt: &last, Stage: "checkpoint:recon", ProbesDone: 3, ElapsedMs: 4000, RunningMs: 4000, DriverMs: 3_600_000,
		HypothesesLeft: ints(3), CurrentPass: ints(1), MaxPasses: ints(3), EstimateMs: int64p(3000 * 5),
	}
	if got, exp := progressString(*p), progressString(want); got != exp {
		t.Fatalf("progress\n got %s\nwant %s", got, exp)
	}
}

func int64p(n int64) *int64 { return &n }

func progressString(p Progress) string {
	b, _ := json.Marshal(p)
	return string(b)
}

func TestAFailedPublishAfterAdmissionIsRepublishedByTheReaper(t *testing.T) {
	d := newDBHarness(t, twoTurns)
	down := func(Message) error { return errors.New("broker down") }
	got, err := d.db.Admit(context.Background(), 1, nil, down)
	if err == nil || len(got) != 1 {
		t.Fatalf("admitted %v with error %v, want the scan and the publish error", got, err)
	}
	if sc := d.get(t); sc.Status != StatusRunning {
		t.Fatalf("scan is %s after a failed publish, want running", sc.Status)
	}

	d.clock.Add(StaleAfter + time.Second)
	d.reaper().Once(context.Background())
	d.run(t)
	if sc := d.get(t); sc.Status != StatusWaitingForUser {
		t.Fatalf("scan is %s after the reaper, want it at its first checkpoint", sc.Status)
	}
}
