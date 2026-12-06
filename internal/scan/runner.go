package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	Store        Store
	Endpoint     model.Endpoint
	Tools        Tools
	RecordsDir   string
	ScratchDir   string
	DownloadPath string
	Publish      func(Message) error
	Log          logrus.FieldLogger
	Now          func() time.Time
	// Header holds what every record pins besides the scan itself: service version, tool pins, configuration.
	Header map[string]any
	// MaxToolTurns caps the model turns of one probe.
	MaxToolTurns int
	// ToolResultMaxBytes caps each tool result.
	ToolResultMaxBytes int
}

// errUser is a failure whose text is safe to show: it names no source.
type errUser struct{ msg string }

func (e errUser) Error() string { return e.msg }

// ErrRunAnalysisFirst is the failure when a scan's checkout is gone.
var ErrRunAnalysisFirst = errUser{"The analysis checkout is gone: run an analysis first."}

func (r *Runner) scanDir(id uuid.UUID) string   { return filepath.Join(r.RecordsDir, id.String()) }
func (r *Runner) archive(id uuid.UUID) string   { return filepath.Join(r.scanDir(id), "source.tar.gz") }
func (r *Runner) recordDir(id uuid.UUID) string { return filepath.Join(r.scanDir(id), "record") }

// Handle runs the step a message names. Stale messages are dropped.
func (r *Runner) Handle(ctx context.Context, msg Message) error {
	log := r.Log.WithFields(logrus.Fields{"scan_id": msg.ScanID, "seq": msg.Seq})
	sc, err := r.Store.Get(ctx, msg.ScanID)
	if err != nil {
		log.WithError(err).Warn("scan not found for step message")
		return nil
	}
	if sc.Status != StatusRunning || sc.StepSeq != msg.Seq || sc.NextStep == nil {
		log.WithFields(logrus.Fields{"status": sc.Status, "step_seq": sc.StepSeq}).Debug("dropped a stale step message")
		return nil
	}
	step := *sc.NextStep
	log = log.WithField("step", step.Kind)
	started := r.Now()
	log.Info("step started")
	out, st, err := r.run(ctx, sc, step, log)
	if err != nil {
		return r.fail(ctx, sc, step.Kind, err, log)
	}
	status := StatusRunning
	switch {
	case out.Wait != nil:
		err = r.Store.Wait(ctx, sc.ID, msg.Seq, st, *out.Wait)
		status = StatusWaitingForUser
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
	log.WithFields(logrus.Fields{"duration_ms": r.Now().Sub(started).Milliseconds(), "status": status}).Info("step finished")
	if out.Next != nil {
		return r.Publish(Message{ScanID: sc.ID, Seq: msg.Seq + 1})
	}
	return nil
}

// recorder adapts the record writer to the pipeline.
type recorder struct{ w *record.Writer }

func (rc recorder) Append(t string, data any) error {
	_, err := rc.w.Append(t, data)
	return err
}

func (r *Runner) run(ctx context.Context, sc *Scan, step Step, log logrus.FieldLogger) (pipeline.Outcome, *pipeline.State, error) {
	st := &pipeline.State{}
	if step.Kind == StepSnapshot {
		if err := r.snapshot(ctx, sc, log); err != nil {
			return pipeline.Outcome{}, nil, err
		}
		first := pipeline.Start(st, sc.Mode, r.Now())
		return pipeline.Outcome{Next: &first}, st, nil
	}
	if len(sc.Pipeline) > 0 {
		if err := json.Unmarshal(sc.Pipeline, st); err != nil {
			return pipeline.Outcome{}, nil, fmt.Errorf("read pipeline state: %w", err)
		}
	}
	if sc.SourceSHA256 == nil {
		return pipeline.Outcome{}, nil, errors.New("scan has no source")
	}
	if err := source.Unpack(r.archive(sc.ID), *sc.SourceSHA256, r.ScratchDir); err != nil {
		return pipeline.Outcome{}, nil, err
	}
	w, err := record.Open(r.recordDir(sc.ID), r.Now)
	if err != nil {
		return pipeline.Outcome{}, nil, err
	}
	var answer *pipeline.Answer
	if step.Kind == pipeline.StepApply {
		if answer, err = r.answer(ctx, sc.ID, step); err != nil {
			return pipeline.Outcome{}, nil, err
		}
	}
	e := &pipeline.Engine{
		Endpoint: r.Endpoint, Tools: r.Tools, Record: recorder{w}, Now: r.Now, Log: log,
		Heartbeat: func() { _ = r.Store.Heartbeat(ctx, sc.ID) },
	}
	out, err := e.Run(ctx, st, step, answer)
	return out, st, err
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
	log.WithError(cause).Warn("step failed")
	if w, err := record.Open(r.recordDir(sc.ID), r.Now); err == nil {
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

func (r *Runner) snapshot(ctx context.Context, sc *Scan, log logrus.FieldLogger) error {
	if sc.AnalysisID == nil {
		return ErrRunAnalysisFirst
	}
	a, err := r.Store.Analysis(ctx, *sc.AnalysisID)
	if err != nil {
		return ErrRunAnalysisFirst
	}
	if err := os.MkdirAll(r.scanDir(sc.ID), 0o750); err != nil {
		return err
	}
	sha, err := source.Snapshot(r.checkoutPath(sc, a), r.archive(sc.ID))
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
	header := map[string]any{
		"scanId": sc.ID, "organizationId": sc.OrganizationID, "projectId": sc.ProjectID,
		"analysisId": sc.AnalysisID, "mode": sc.Mode, "createdOn": sc.CreatedOn,
		"sourceState": map[string]any{"commit": commit, "branch": a.Branch, "archiveSha256": sha},
		"endpoint":    r.Endpoint.Settings(),
	}
	for k, v := range r.Header {
		header[k] = v
	}
	// A rerun after a crash keeps the record it already started.
	if _, err := record.Read(r.recordDir(sc.ID)); err != nil {
		_ = os.RemoveAll(r.recordDir(sc.ID))
		if _, err := record.Create(r.recordDir(sc.ID), header, r.Now); err != nil {
			return err
		}
	}
	log.WithField("archive_bytes", fileSize(r.archive(sc.ID))).Info("source copied")
	return r.Store.SetSource(ctx, sc.ID, sc.StepSeq, commit, sha, r.Endpoint.Settings())
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

