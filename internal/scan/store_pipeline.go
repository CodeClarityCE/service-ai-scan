package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/CodeClarityCE/service-ai-scan/internal/pipeline"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// PipelineStore is the part of the store the pipeline's steps need.
type PipelineStore interface {
	// Commit saves the state and its rows (when st is not nil), and records that step seq finished like Advance.
	Commit(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, next *Step, status string) error
	// Wait saves the state, stores a waiting checkpoint and leaves the scan waiting_for_user.
	Wait(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, view pipeline.View) error
	// AnswerItself saves the state, stores the checkpoint already answered with d by the service, and
	// queues the step that applies it; the scan stays running. It returns that step.
	AnswerItself(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, view pipeline.View, d pipeline.Decision) (Step, error)
	// Skipped reports whether a person asked to skip the scan's hypothesis.
	Skipped(ctx context.Context, scanID uuid.UUID, key string) (bool, error)
	// Checkpoint reads one of the scan's checkpoints.
	Checkpoint(ctx context.Context, scanID, id uuid.UUID) (*Checkpoint, error)
}

func (s *DBStore) Commit(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, next *Step, status string) error {
	return s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if st != nil {
			if err := s.saveState(ctx, tx, id, st); err != nil {
				return err
			}
		}
		q := tx.NewUpdate().Model((*Scan)(nil)).
			Set("step_seq = step_seq + 1").Set("next_step = ?", next).Set("status = ?", status).
			Set("heartbeat_at = ?", s.Now()).Set("step_attempt = 0").Set("requeued_at = NULL")
		if next != nil {
			q = q.Set("stage = ?", next.Kind)
		} else {
			q = q.Set("ended_on = ?", s.Now())
		}
		res, err := q.Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
		if err := checkOne(res, err); err != nil {
			return err
		}
		return s.ended(ctx, tx, id, status)
	})
}

func (s *DBStore) Wait(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, view pipeline.View) error {
	return s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if err := s.saveState(ctx, tx, id, st); err != nil {
			return err
		}
		res, err := tx.NewUpdate().Model((*Scan)(nil)).
			Set("step_seq = step_seq + 1").Set("next_step = NULL").Set("status = ?", StatusWaitingForUser).
			Set("stage = ?", "checkpoint:"+view.Kind).Set("heartbeat_at = ?", s.Now()).
			Set("step_attempt = 0").Set("requeued_at = NULL").
			Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
		if err := checkOne(res, err); err != nil {
			return err
		}
		cp := &Checkpoint{ID: uuid.New(), ScanID: id, Seq: view.Seq, Kind: view.Kind, Status: CheckpointWaiting, View: view, CreatedOn: s.Now()}
		_, err = tx.NewInsert().Model(cp).ExcludeColumn("decision", "answeredById", "answered_on", "decision_ms", "why_count").Exec(ctx)
		if err != nil {
			return err
		}
		return notifyWaiting(ctx, tx, cp)
	})
}

func (s *DBStore) AnswerItself(ctx context.Context, id uuid.UUID, seq int, st *pipeline.State, view pipeline.View, d pipeline.Decision) (Step, error) {
	cp := &Checkpoint{ID: uuid.New(), ScanID: id, Seq: view.Seq, Kind: view.Kind, Status: CheckpointAnswered, View: view, Decision: &d, CreatedOn: s.Now()}
	now := s.Now()
	cp.AnsweredOn = &now
	step := Step{Kind: pipeline.StepApply, CheckpointID: cp.ID.String()}
	err := s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if err := s.saveState(ctx, tx, id, st); err != nil {
			return err
		}
		res, err := tx.NewUpdate().Model((*Scan)(nil)).
			Set("step_seq = step_seq + 1").Set("next_step = ?", &step).Set("stage = ?", step.Kind).
			Set("heartbeat_at = ?", now).Set("step_attempt = 0").Set("requeued_at = NULL").
			Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
		if err := checkOne(res, err); err != nil {
			return err
		}
		_, err = tx.NewInsert().Model(cp).ExcludeColumn("answeredById", "decision_ms", "why_count").Exec(ctx)
		return err
	})
	return step, err
}

func (s *DBStore) Skipped(ctx context.Context, scanID uuid.UUID, key string) (bool, error) {
	var skipped bool
	err := s.DB.NewRaw(`SELECT EXISTS (SELECT 1 FROM ai_scan_hypothesis WHERE "scanId" = ? AND key = ? AND skipped_on IS NOT NULL)`,
		scanID, key).Scan(ctx, &skipped)
	return skipped, err
}

func (s *DBStore) Checkpoint(ctx context.Context, scanID, id uuid.UUID) (*Checkpoint, error) {
	cp := &Checkpoint{}
	err := s.DB.NewSelect().Model(cp).Where(`id = ? AND "scanId" = ?`, id, scanID).Scan(ctx)
	if err != nil {
		return nil, err
	}
	return cp, nil
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func nullStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// saveState stores the pipeline state and brings the slice, hypothesis and finding rows in line with it.
func (s *DBStore) saveState(ctx context.Context, tx bun.Tx, id uuid.UUID, st *pipeline.State) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if _, err := tx.NewUpdate().Model((*Scan)(nil)).Set("pipeline = ?", string(raw)).Where("id = ?", id).Exec(ctx); err != nil {
		return err
	}
	now := s.Now()
	for _, sl := range st.Slices {
		eps, _ := json.Marshal(sl.EntryPoints)
		why := sl.Why
		if sl.Removed {
			why = "removed at the recon checkpoint"
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO ai_scan_slice ("scanId", key, kind, title, summary, exposure, entry_points, rank, kept, kept_reason, source, created_on)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT ("scanId", key) DO UPDATE SET kind = EXCLUDED.kind, title = EXCLUDED.title, summary = EXCLUDED.summary,
			exposure = EXCLUDED.exposure, entry_points = EXCLUDED.entry_points, rank = EXCLUDED.rank, kept = EXCLUDED.kept,
			kept_reason = EXCLUDED.kept_reason`,
			id, sl.Key, sl.Kind, clip(sl.Title, 200), nullStr(sl.Summary), nullStr(sl.Exposure), string(eps),
			nullInt(sl.Rank), sl.Active(), why, sl.Source, now)
		if err != nil {
			return err
		}
	}
	for _, h := range st.Hypotheses {
		var ov []string
		for _, o := range h.Overlap {
			ov = append(ov, o.String())
		}
		ovJSON, _ := json.Marshal(nonNil(ov))
		detail, _ := json.Marshal(map[string]any{
			"reason": h.Reason, "source": h.Source, "pick": h.Pick, "passes": h.Passes, "stop": h.Stop,
			"queue": slices.Index(st.Queue, h.Key) + 1, "confidence": pipeline.Confidence(h.Likelihood), "summaryFallback": h.SummaryFallback,
		})
		_, err := tx.ExecContext(ctx, `INSERT INTO ai_scan_hypothesis ("scanId", key, focus, summary, likelihood, severity, overlap, status, detail, created_on, "sliceId")
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT id FROM ai_scan_slice WHERE "scanId" = ? AND key = ?))
			ON CONFLICT ("scanId", key) DO UPDATE SET summary = EXCLUDED.summary, overlap = EXCLUDED.overlap,
			status = EXCLUDED.status, detail = EXCLUDED.detail`,
			id, h.Key, h.Focus, nullStr(h.Summary), h.Likelihood, nullStr(h.Severity), string(ovJSON), h.Status, string(detail), now, id, h.Slice)
		if err != nil {
			return err
		}
	}
	for _, f := range st.Findings {
		detail, _ := json.Marshal(newFindingDetail(&f))
		verdict := findingVerdict(&f)
		_, err := tx.ExecContext(ctx, `INSERT INTO ai_scan_finding ("scanId", key, summary, cwe, severity, confidence, file, line, verdict, detail, created_on, "hypothesisId")
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT id FROM ai_scan_hypothesis WHERE "scanId" = ? AND key = ?))
			ON CONFLICT ("scanId", key) DO UPDATE SET summary = EXCLUDED.summary, verdict = EXCLUDED.verdict, detail = EXCLUDED.detail`,
			id, f.Key, nullStr(f.Summary), nullStr(f.CWE), nullStr(f.Severity), nullStr(f.Confidence), clip(f.File, 1000),
			nullInt(f.StartLine), nullStr(verdict), string(detail), now, id, f.Hypothesis)
		if err != nil {
			return err
		}
	}
	for _, f := range st.Findings {
		if f.MergedInto == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_scan_finding SET "mergedIntoId" = (SELECT id FROM ai_scan_finding WHERE "scanId" = ? AND key = ?) WHERE "scanId" = ? AND key = ?`,
			id, f.MergedInto, id, f.Key); err != nil {
			return err
		}
	}
	return s.saveCheckpointReviews(ctx, tx, id, st)
}

// saveCheckpointReviews gives each finding answered at the findings checkpoint its review, once,
// authored by the person who answered.
func (s *DBStore) saveCheckpointReviews(ctx context.Context, tx bun.Tx, id uuid.UUID, st *pipeline.State) error {
	for _, f := range st.Findings {
		r, ok := checkpointReviews[f.Review]
		if !ok || f.MergedInto != "" {
			continue
		}
		_, err := tx.ExecContext(ctx, `WITH changed AS (
				UPDATE ai_scan_finding f SET review_state = ?, review_expires_on = NULL
				WHERE f."scanId" = ? AND f.key = ? AND f.review_state = 'unreviewed'
				AND NOT EXISTS (SELECT 1 FROM ai_scan_finding_review r WHERE r."findingId" = f.id AND r.source = 'checkpoint')
				RETURNING f.id)
			INSERT INTO ai_scan_finding_review ("findingId", state, note, source, created_on, "authorId")
			SELECT changed.id, ?, ?, 'checkpoint', ?, (SELECT "answeredById" FROM ai_scan_checkpoint
				WHERE "scanId" = ? AND kind = ? AND status = 'answered' ORDER BY seq DESC LIMIT 1)
			FROM changed`,
			r.state, id, f.Key, r.state, r.note, s.Now(), id, pipeline.CheckpointFindings)
		if err != nil {
			return err
		}
	}
	return nil
}

func nullInt(n int) *int {
	if n == 0 {
		return nil
	}
	return &n
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// errNoCheckpoint is returned when an apply step names no stored answer.
var errNoCheckpoint = errors.New("apply step without an answered checkpoint")
