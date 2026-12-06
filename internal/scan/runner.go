package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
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
	if sc.Status != StatusRunning || sc.StepSeq != msg.Seq || sc.NextStep == nil {
		log.WithFields(logrus.Fields{"status": sc.Status, "step_seq": sc.StepSeq}).Debug("dropped a stale step message")
		return nil
	}
	kind := sc.NextStep.Kind
	log = log.WithField("step", kind)
	started := r.Now()
	log.Info("step started")
	next, status, err := r.run(ctx, sc, kind, log)
	if errors.Is(err, ErrScanGone) {
		log.Info("scan was deleted during the step; it ends here")
		return nil
	}
	if err != nil {
		return r.fail(ctx, sc, kind, err, log)
	}
	if err := r.Store.Advance(ctx, sc.ID, msg.Seq, next, status); err != nil {
		if errors.Is(err, ErrStale) {
			log.Info("scan moved on during the step; its result is dropped")
			return nil
		}
		return err
	}
	log.WithFields(logrus.Fields{"duration_ms": r.Now().Sub(started).Milliseconds(), "status": status}).Info("step finished")
	if next != nil {
		return r.Publish(Message{ScanID: sc.ID, Seq: msg.Seq + 1})
	}
	return nil
}

func (r *Runner) run(ctx context.Context, sc *Scan, kind string, log logrus.FieldLogger) (*Step, string, error) {
	switch kind {
	case StepSnapshot:
		return &Step{Kind: StepProbe}, StatusRunning, r.snapshot(ctx, sc, log)
	case StepProbe:
		return &Step{Kind: StepFinish}, StatusRunning, r.probe(ctx, sc, log)
	case StepFinish:
		return nil, StatusFinished, r.finish(ctx, sc)
	}
	return nil, "", fmt.Errorf("unknown step kind %q", kind)
}

func (r *Runner) fail(ctx context.Context, sc *Scan, kind string, cause error, log logrus.FieldLogger) error {
	reason := "The scan failed during the " + kind + " step."
	var u errUser
	if errors.As(cause, &u) {
		reason = u.msg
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

func (r *Runner) snapshot(ctx context.Context, sc *Scan, log logrus.FieldLogger) error {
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
	if err := os.MkdirAll(r.scanDir(sc), 0o750); err != nil {
		return err
	}
	sha, err := source.Snapshot(r.checkoutPath(sc, a), r.archive(sc))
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
	return r.Store.SetSource(ctx, sc.ID, sc.StepSeq, commit, sha, r.Endpoint.Settings())
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

const probeSystem = "You are auditing a project for security flaws. Use the tools to read its code."
const probeTask = "List the project's top-level folder and say what kind of project it is."

func (r *Runner) probe(ctx context.Context, sc *Scan, log logrus.FieldLogger) error {
	if sc.SourceSHA256 == nil {
		return errors.New("scan has no source")
	}
	if err := source.Unpack(r.archive(sc), *sc.SourceSHA256, r.ScratchDir); err != nil {
		return err
	}
	w, err := r.openRecord(ctx, sc)
	if err != nil {
		return err
	}
	var toolDefs []model.Tool
	for _, d := range tools.Definitions() {
		toolDefs = append(toolDefs, model.Tool{Name: d.Name, Description: d.Description, InputSchema: d.InputSchema})
	}
	req := model.Request{
		System:   probeSystem,
		Messages: []model.Message{{Role: "user", Content: []model.Block{{Type: model.BlockText, Text: probeTask}}}},
		Tools:    toolDefs,
	}
	if _, err := w.Append("probe.started", map[string]any{"step": StepProbe, "seq": sc.StepSeq}); err != nil {
		return err
	}
	for turn := 1; ; turn++ {
		if turn > r.MaxToolTurns {
			_, err := w.Append("probe.finished", map[string]any{"outcome": "turn-limit", "turns": turn - 1})
			return err
		}
		ex, err := r.Endpoint.Send(ctx, req)
		if err != nil {
			return err
		}
		if _, err := w.Append("model.exchange", map[string]any{"turn": turn, "exchange": ex}); err != nil {
			return err
		}
		if err := r.alive(ctx, sc.ID); err != nil {
			return err
		}
		_ = r.Store.Heartbeat(ctx, sc.ID)
		log.WithFields(logrus.Fields{"turn": turn, "stop_reason": ex.StopReason, "latency_ms": ex.LatencyMs,
			"input_tokens": ex.Usage.InputTokens, "output_tokens": ex.Usage.OutputTokens}).Info("model turn")
		if ex.StopReason == model.StopError {
			return errUser{"The model endpoint answered with an error."}
		}
		req.Messages = append(req.Messages, model.Message{Role: "assistant", Content: ex.Content})
		var results []model.Block
		for _, b := range ex.Content {
			if b.Type != model.BlockToolUse {
				continue
			}
			resp := r.Tools.Call(ctx, b.Name, b.Input)
			if tools.IsUnavailable(resp) {
				return errUser{"The scan's tools container did not answer."}
			}
			if _, err := w.Append("tool.call", map[string]any{"turn": turn, "toolUseId": b.ID, "name": b.Name, "input": b.Input, "result": resp}); err != nil {
				return err
			}
			log.WithFields(logrus.Fields{"tool": b.Name, "outcome": resp.Outcome, "truncated": resp.Truncated}).Info("tool call")
			if resp.Outcome == tools.OutcomeContainmentFailure {
				return errUser{"A tool reached past the scan's source; the scan was stopped."}
			}
			content, isErr := resp.Content, resp.Outcome != tools.OutcomeOK
			if isErr {
				content = resp.Reason
			} else {
				content = tools.WrapAsData(b.Name, content)
			}
			results = append(results, model.Block{Type: model.BlockToolResult, ToolUseID: b.ID, Content: content, IsError: isErr})
		}
		if len(results) == 0 {
			_, err := w.Append("probe.finished", map[string]any{"outcome": ex.StopReason, "turns": turn})
			return err
		}
		req.Messages = append(req.Messages, model.Message{Role: "user", Content: results})
	}
}

func (r *Runner) finish(ctx context.Context, sc *Scan) error {
	w, err := r.openRecord(ctx, sc)
	if err != nil {
		return err
	}
	_, err = w.Append("scan.finished", map[string]any{"status": StatusFinished})
	return err
}
