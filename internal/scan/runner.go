package scan

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/CodeClarityCE/service-ai-scan/internal/source"
	"github.com/CodeClarityCE/service-ai-scan/internal/tools"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// Tools is the worker's side of the tools container.
type Tools interface {
	Call(ctx context.Context, tool string, input json.RawMessage) tools.Response
}

// Runner runs one step of a scan per message.
type Runner struct {
	Store Store
	// Endpoint, when set, serves every scan (the fake endpoint); otherwise EndpointFor builds each
	// scan's endpoint from the settings it froze at start.
	Endpoint     model.Endpoint
	EndpointFor  func(sc *Scan) (model.Endpoint, error)
	Tools        Tools
	RecordsDir   string
	ScratchDir   string
	DownloadPath string
	Publish      func(Message) error
	Log          logrus.FieldLogger
	Now          func() time.Time
	// Header holds what every record pins besides the scan itself: service version, tool pins, configuration.
	Header map[string]any
	// PipelineProgress reports what only the pipeline knows for the progress line; nil leaves it out.
	PipelineProgress func(ctx context.Context, sc *Scan) (PipelineProgress, error)
	// WrapUp runs in the stop step on the findings so far; nil does nothing.
	WrapUp func(ctx context.Context, sc *Scan, log logrus.FieldLogger) error
}

// errUser is a failure whose text is safe to show: it names no source.
type errUser struct{ msg string }

func (e errUser) Error() string { return e.msg }

// ErrRunAnalysisFirst is the failure when a scan's checkout is gone.
var ErrRunAnalysisFirst = errUser{"The analysis checkout is gone: run an analysis first."}

// ErrScanGone means the scan row was deleted mid-step, so the step ends without writing anything.
var ErrScanGone = errors.New("scan was deleted")

// alive returns ErrScanGone once the scan row is gone; every write of a step checks it first.
func (r *Runner) alive(ctx context.Context, id uuid.UUID) error {
	ok, err := r.Store.Exists(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return ErrScanGone
	}
	return nil
}

// scanRecord appends to a scan's record only while its row exists.
type scanRecord struct {
	w     *record.Writer
	alive func() error
}

func (s scanRecord) Append(eventType string, data any) (record.Event, error) {
	if err := s.alive(); err != nil {
		return record.Event{}, err
	}
	return s.w.Append(eventType, data)
}

// openRecord opens the scan's record for appends guarded by its row.
func (r *Runner) openRecord(ctx context.Context, sc *Scan) (scanRecord, error) {
	if err := r.alive(ctx, sc.ID); err != nil {
		return scanRecord{}, err
	}
	w, err := record.Open(r.recordDir(sc), r.Now)
	if err != nil {
		return scanRecord{}, err
	}
	return scanRecord{w: w, alive: func() error { return r.alive(ctx, sc.ID) }}, nil
}

// ScanDir is where a scan's record and source archive live: one folder per organization, then per scan.
func ScanDir(recordsDir string, org, scan uuid.UUID) string {
	return filepath.Join(recordsDir, org.String(), scan.String())
}

func (r *Runner) scanDir(sc *Scan) string   { return ScanDir(r.RecordsDir, sc.OrganizationID, sc.ID) }
func (r *Runner) archive(sc *Scan) string   { return filepath.Join(r.scanDir(sc), "source.tar.gz") }
func (r *Runner) recordDir(sc *Scan) string { return filepath.Join(r.scanDir(sc), "record") }

// Handle runs the step a message names. Stale messages are dropped.
func (r *Runner) Handle(ctx context.Context, msg Message) error {
	log := r.Log.WithFields(logrus.Fields{"scan_id": msg.ScanID, "seq": msg.Seq})
	sc, err := r.Store.Get(ctx, msg.ScanID)
	if errors.Is(err, sql.ErrNoRows) {
		log.Info("scan was deleted; step message dropped")
		return nil
	}
	if err != nil {
		log.WithError(err).Warn("could not read the scan for a step message")
		return nil
	}
	log = log.WithFields(logrus.Fields{"organization_id": sc.OrganizationID, "project_id": sc.ProjectID})
	if sc.Status != StatusRunning || sc.StepSeq != msg.Seq || sc.NextStep == nil {
		log.WithFields(logrus.Fields{"status": sc.Status, "step_seq": sc.StepSeq}).Debug("dropped a stale step message")
		return nil
	}
	attempt, err := r.Store.Claim(ctx, sc.ID, msg.Seq, r.Now().Add(-StaleAfter))
	if errors.Is(err, ErrStale) {
		log.Debug("dropped a step message: another worker holds the step")
		return nil
	}
	if err != nil {
		return err
	}
	kind := sc.NextStep.Kind
	started := r.Now()
	run := &stepRun{scan: sc.ID, seq: msg.Seq, attempt: attempt, kind: kind, mark: started, cost: costOf(sc), spent: sc.CostUSD}
	if attempt > 1 {
		// The events since the last step's end belong to a cut-off attempt; the step reruns from its start.
		log.WithField("attempt", attempt).Info("step resumed after a lost worker")
		abandoned := map[string]any{"seq": msg.Seq, "step": kind, "attempt": attempt - 1}
		// Where the cut-off attempt began, so replay can skip its events.
		if st, err := loadState(sc); err == nil && st != nil && st.RecordEvents != nil {
			abandoned["fromEvent"] = *st.RecordEvents
		}
		if err := r.appendIfRecorded(ctx, sc, "step.abandoned", abandoned); err != nil {
			return r.fail(ctx, sc, kind, err, log)
		}
	}
	stop, err := r.shouldStop(ctx, run, Beat{StopRequested: sc.StopRequested, RunningMs: sc.RunningMs})
	if err != nil {
		return err
	}
	if stop {
		kind, run.kind = StepStop, StepStop
		if fresh, err := r.Store.Get(ctx, sc.ID); err == nil {
			sc.StopReason = fresh.StopReason
		}
	}
	log = log.WithField("step", kind)
	ctx = withStep(ctx, run)
	log.Info("step started")
	out, st, err := r.run(ctx, sc, kind, log)
	switch {
	case errors.Is(err, errSuperseded), errors.Is(err, ErrScanGone):
		log.Info("step taken over or scan deleted; this worker stops")
		return nil
	case errors.Is(err, errStopRequested):
		// The step's partial state is dropped; the stop step wraps up the state as last saved.
		out, st = pipeline.Outcome{Next: &Step{Kind: StepStop}}, nil
	case err != nil:
		return r.fail(ctx, sc, kind, err, log)
	}
	// Count the rest of the step's time, and catch a stop asked for after its last model turn.
	b, err := r.beat(ctx, run)
	if errors.Is(err, errSuperseded) {
		log.Info("step taken over or scan gone; its result is dropped")
		return nil
	}
	if err == nil && (out.Next != nil || out.Wait != nil) {
		if stop, _ := r.shouldStop(ctx, run, b); stop {
			out = pipeline.Outcome{Next: &Step{Kind: StepStop}}
		}
	}
	if st != nil {
		// The snapshot step creates the record with no events.
		n := 0
		if run.events != nil {
			n = run.events()
		}
		st.RecordEvents = &n
	}
	status := StatusRunning
	switch {
	case kind == StepStop:
		status = StatusStopped
		err = r.Store.Commit(ctx, sc.ID, msg.Seq, st, nil, status)
	case out.Wait != nil && sc.Mode == ModeUnattended:
		// Unattended: the service answers with the pass decision and goes on to apply it.
		var next Step
		next, err = r.Store.AnswerItself(ctx, sc.ID, msg.Seq, st, *out.Wait, pipeline.PassDecision(*out.Wait))
		out.Next = &next
		log.WithFields(logrus.Fields{"checkpoint_seq": out.Wait.Seq, "kind": out.Wait.Kind}).Info("checkpoint answered with the pass decision")
	case out.Wait != nil:
		status = StatusWaitingForUser
		err = r.Store.Wait(ctx, sc.ID, msg.Seq, st, *out.Wait)
	case out.Done:
		status = StatusFinished
		err = r.Store.Commit(ctx, sc.ID, msg.Seq, st, nil, status)
	default:
		err = r.Store.Commit(ctx, sc.ID, msg.Seq, st, out.Next, status)
	}
	if err != nil {
		if errors.Is(err, ErrStale) {
			log.Info("scan moved on during the step; its result is dropped")
			return nil
		}
		return err
	}
	took := r.Now().Sub(started)
	log.WithFields(logrus.Fields{"duration_ms": took.Milliseconds(), "status": status}).Info("step finished")
	// A step that talked to the model counts as a probe.
	var probe *time.Duration
	if run.turns > 0 {
		probe = &took
	}
	// The progress line counts from the state this step left, not the one it started from.
	if st != nil {
		if raw, err := json.Marshal(st); err == nil {
			sc.Pipeline = raw
		}
	}
	r.saveProgress(ctx, sc, probe)
	if out.Next != nil {
		return r.Publish(Message{ScanID: sc.ID, Seq: msg.Seq + 1})
	}
	return nil
}

// recorder adapts the scan's guarded record to the pipeline.
type recorder struct{ w scanRecord }

func (rc recorder) Append(t string, data any) error {
	_, err := rc.w.Append(t, data)
	return err
}

// loadState reads the pipeline state saved on the scan row; nil when there is none yet.
func loadState(sc *Scan) (*pipeline.State, error) {
	if len(sc.Pipeline) == 0 || string(sc.Pipeline) == "null" {
		return nil, nil
	}
	st := &pipeline.State{}
	if err := json.Unmarshal(sc.Pipeline, st); err != nil {
		return nil, fmt.Errorf("read pipeline state: %w", err)
	}
	return st, nil
}

// engine builds the pipeline engine for one step of a scan.
func (r *Runner) engine(ctx context.Context, sc *Scan, log logrus.FieldLogger) (*pipeline.Engine, error) {
	if sc.SourceSHA256 == nil {
		return nil, errors.New("scan has no source")
	}
	if err := source.Unpack(r.archive(sc), *sc.SourceSHA256, r.ScratchDir); err != nil {
		return nil, err
	}
	endpoint, err := r.endpoint(sc)
	if err != nil {
		return nil, err
	}
	w, err := r.openRecord(ctx, sc)
	if err != nil {
		return nil, err
	}
	if run := stepOf(ctx); run != nil {
		run.events = w.w.Events
	}
	return &pipeline.Engine{
		Endpoint: endpoint, Tools: r.Tools, Record: recorder{w}, Now: r.Now, Log: log,
		BeforeProbe: func() error { return r.beforeProbe(ctx) },
		Skipped:     func(key string, _ int) (bool, error) { return r.Store.Skipped(ctx, sc.ID, key) },
		TurnDone: func(u model.Usage) error {
			err := r.turnDone(ctx, u)
			if errors.Is(err, errStopRequested) {
				return fmt.Errorf("%w: %w", pipeline.ErrStopped, err)
			}
			return err
		},
	}, nil
}

func (r *Runner) run(ctx context.Context, sc *Scan, kind string, log logrus.FieldLogger) (pipeline.Outcome, *pipeline.State, error) {
	switch kind {
	case StepSnapshot:
		if err := r.snapshot(ctx, sc, log); err != nil {
			return pipeline.Outcome{}, nil, err
		}
		st := &pipeline.State{}
		first := pipeline.Start(st, sc.Mode)
		return pipeline.Outcome{Next: &first}, st, nil
	case StepStop:
		st, err := loadState(sc)
		if err != nil {
			return pipeline.Outcome{}, nil, err
		}
		if st != nil && sc.SourceSHA256 != nil {
			e, err := r.engine(ctx, sc, log)
			if err != nil {
				return pipeline.Outcome{}, nil, err
			}
			if err := r.skipUsedProbeIDs(ctx, sc, st); err != nil {
				return pipeline.Outcome{}, nil, err
			}
			if err := e.WrapUp(ctx, st); err != nil {
				return pipeline.Outcome{}, nil, err
			}
		}
		// stop also runs the optional Runner.WrapUp hook.
		return pipeline.Outcome{Done: true}, st, r.stop(ctx, sc, log)
	}
	st, err := loadState(sc)
	if err != nil {
		return pipeline.Outcome{}, nil, err
	}
	if st == nil {
		return pipeline.Outcome{}, nil, errors.New("scan has no pipeline state")
	}
	var answer *pipeline.Answer
	if sc.NextStep.Kind == pipeline.StepApply {
		if answer, err = r.answer(ctx, sc.ID, *sc.NextStep); err != nil {
			return pipeline.Outcome{}, nil, err
		}
	}
	e, err := r.engine(ctx, sc, log)
	if err != nil {
		return pipeline.Outcome{}, nil, err
	}
	if err := r.skipUsedProbeIDs(ctx, sc, st); err != nil {
		return pipeline.Outcome{}, nil, err
	}
	out, err := e.Run(ctx, st, *sc.NextStep, answer)
	return out, st, err
}

// skipUsedProbeIDs moves the probe counter past ids a cut-off or dropped attempt already used, so a
// rerun's probes never share an id with the abandoned ones. Only a rerun or the stop step reads the record.
func (r *Runner) skipUsedProbeIDs(ctx context.Context, sc *Scan, st *pipeline.State) error {
	if run := stepOf(ctx); run == nil || (run.attempt <= 1 && run.kind != StepStop) {
		return nil
	}
	n, err := highestProbe(r.recordDir(sc))
	if err != nil {
		return err
	}
	st.ProbeCount = max(st.ProbeCount, n)
	return nil
}

// highestProbe is the largest n of a probe.started event's P<n> id in a record's events file.
func highestProbe(dir string) (int, error) {
	f, err := os.OpenInRoot(dir, "events.jsonl")
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	highest := 0
	for sc.Scan() {
		var ev struct {
			Type string `json:"type"`
			Data struct {
				ProbeID string `json:"probeId"`
			} `json:"data"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Type != "probe.started" {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(ev.Data.ProbeID, "P")); err == nil {
			highest = max(highest, n)
		}
	}
	return highest, sc.Err()
}

// answer loads the checkpoint answer an apply step applies.
func (r *Runner) answer(ctx context.Context, scanID uuid.UUID, step Step) (*pipeline.Answer, error) {
	id, err := uuid.Parse(step.CheckpointID)
	if err != nil {
		return nil, errNoCheckpoint
	}
	cp, err := r.Store.Checkpoint(ctx, scanID, id)
	if err != nil || cp.Status != CheckpointAnswered || cp.Decision == nil {
		return nil, errNoCheckpoint
	}
	a := &pipeline.Answer{CheckpointID: cp.ID.String(), View: cp.View, Decision: *cp.Decision}
	// A checkpoint nobody answered was answered by the service (unattended mode).
	a.DecidedBy = pipeline.ServiceAnswer
	if cp.AnsweredBy != nil {
		a.DecidedBy = cp.AnsweredBy.String()
	}
	if cp.DecisionMs != nil {
		a.DecisionMs = *cp.DecisionMs
	}
	if cp.WhyCount != nil {
		a.WhyCount = *cp.WhyCount
	}
	return a, nil
}

func (r *Runner) fail(ctx context.Context, sc *Scan, kind string, cause error, log logrus.FieldLogger) error {
	reason := "The scan failed during the " + kind + " step."
	var u errUser
	var pu pipeline.UserError
	if errors.As(cause, &u) {
		reason = u.msg
	} else if errors.As(cause, &pu) {
		reason = pu.Msg
	}
	if err := r.alive(ctx, sc.ID); errors.Is(err, ErrScanGone) {
		log.Info("scan was deleted during the step; it ends here")
		return nil
	}
	log.WithError(cause).Warn("step failed")
	if w, err := r.openRecord(ctx, sc); err == nil {
		_, _ = w.Append("scan.failed", map[string]string{"step": kind, "reason": reason})
	}
	if err := r.Store.Fail(ctx, sc.ID, sc.StepSeq, reason); err != nil && !errors.Is(err, ErrStale) {
		return err
	}
	return nil
}

// checkoutPath is where the downloader left the analysis's checkout.
func (r *Runner) checkoutPath(sc *Scan, a *Analysis) string {
	folder := ""
	if a.Commit != nil {
		folder = strings.TrimSpace(*a.Commit)
	}
	if a.ProjectType == "FILE" || folder == "" {
		folder = a.Branch
		if a.ProjectType == "FILE" && folder == "" {
			folder = "main"
		}
	}
	return filepath.Join(r.DownloadPath, sc.OrganizationID.String(), "projects", sc.ProjectID.String(), folder)
}

// endpoint is the model endpoint a scan runs on.
func (r *Runner) endpoint(sc *Scan) (model.Endpoint, error) {
	if r.Endpoint != nil {
		return r.Endpoint, nil
	}
	if r.EndpointFor == nil {
		return nil, ErrNoEndpoint
	}
	return r.EndpointFor(sc)
}

func (r *Runner) snapshot(ctx context.Context, sc *Scan, log logrus.FieldLogger) error {
	endpoint, err := r.endpoint(sc)
	if err != nil {
		return err
	}
	if sc.AnalysisID == nil {
		return ErrRunAnalysisFirst
	}
	a, err := r.Store.Analysis(ctx, *sc.AnalysisID)
	if err != nil {
		return ErrRunAnalysisFirst
	}
	if err := r.alive(ctx, sc.ID); err != nil {
		return err
	}
	if err := os.MkdirAll(r.scanDir(sc), 0o700); err != nil {
		return err
	}
	checkout := r.checkoutPath(sc, a)
	head := source.Commit(checkout)
	sha, err := source.Snapshot(checkout, r.archive(sc))
	if errors.Is(err, source.ErrCheckoutMissing) {
		return ErrRunAnalysisFirst
	}
	if err != nil {
		return err
	}
	commit := ""
	if a.Commit != nil {
		commit = strings.TrimSpace(*a.Commit)
	}
	// A branch analysis names no commit, so take the checkout's, unless it moved during the copy.
	if commit == "" && a.ProjectType != "FILE" && head == source.Commit(checkout) {
		commit = head
	}
	header := map[string]any{
		"scanId": sc.ID, "organizationId": sc.OrganizationID, "projectId": sc.ProjectID,
		"analysisId": sc.AnalysisID, "mode": sc.Mode, "createdOn": sc.CreatedOn,
		"sourceState": map[string]any{"commit": commit, "branch": a.Branch, "archiveSha256": sha},
		"endpoint":    endpoint.Settings(),
	}
	for k, v := range r.Header {
		header[k] = v
	}
	if err := r.alive(ctx, sc.ID); err != nil {
		return err
	}
	// A rerun after a crash keeps the record it already started.
	if _, err := record.Read(r.recordDir(sc)); err != nil {
		_ = os.RemoveAll(r.recordDir(sc))
		if _, err := record.Create(r.recordDir(sc), header, r.Now); err != nil {
			return err
		}
	}
	log.WithField("archive_bytes", fileSize(r.archive(sc))).Info("source copied")
	return r.Store.SetSource(ctx, sc.ID, sc.StepSeq, commit, sha, endpoint.Settings())
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// appendIfRecorded adds an event to the scan's record when it has one; a scan stopped before
// its snapshot has none.
func (r *Runner) appendIfRecorded(ctx context.Context, sc *Scan, eventType string, data any) error {
	if _, err := os.Stat(r.recordDir(sc)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	w, err := r.openRecord(ctx, sc)
	if err != nil {
		return err
	}
	_, err = w.Append(eventType, data)
	return err
}
