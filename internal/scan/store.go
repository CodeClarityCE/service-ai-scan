package scan

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// ErrStale means the scan moved on, so a step message no longer applies.
var ErrStale = errors.New("step message is stale")

// Store reads and writes a scan's rows.
type Store interface {
	Get(ctx context.Context, id uuid.UUID) (*Scan, error)
	// Exists reports whether the scan row is still there; project and organization delete remove it.
	Exists(ctx context.Context, id uuid.UUID) (bool, error)
	Analysis(ctx context.Context, id uuid.UUID) (*Analysis, error)
	SetSource(ctx context.Context, id uuid.UUID, seq int, commit, sha string, endpoint map[string]any) error
	// Advance records that step seq finished and stores the next step, or ends the scan when next is nil.
	Advance(ctx context.Context, id uuid.UUID, seq int, next *Step, status string) error
	Fail(ctx context.Context, id uuid.UUID, seq int, reason string) error
	// Beat adds elapsed to the running time of the step's claim and reads the stop flag; ErrStale
	// when the claim was taken over, the scan moved on or its row is gone.
	Beat(ctx context.Context, id uuid.UUID, seq, attempt int, elapsed time.Duration) (Beat, error)
	// RequestStop asks a running scan to stop, keeping a reason already given.
	RequestStop(ctx context.Context, id uuid.UUID, reason string) error
	// AddCost adds to the scan's running cost and returns the new total.
	AddCost(ctx context.Context, id uuid.UUID, usd float64) (float64, error)
	// AddTokens adds one model turn's tokens to the progress line and notes when it ended.
	AddTokens(ctx context.Context, id uuid.UUID, input, output int) error
	// SaveProgress appends the probe's duration when given, then rewrites the progress line.
	SaveProgress(ctx context.Context, id uuid.UUID, probe *time.Duration, pp PipelineProgress) error
	// Claim takes the step for this worker: allowed when nobody claimed it yet or the last claim's
	// heartbeat is older than staleBefore. It returns the claim's attempt number, or ErrStale.
	Claim(ctx context.Context, id uuid.UUID, seq int, staleBefore time.Time) (int, error)
	// Requeue republishes the step of each running scan whose heartbeat is older than staleBefore,
	// at most once per staleness window.
	Requeue(ctx context.Context, staleBefore time.Time, publish func(Message) error) ([]uuid.UUID, error)
	// StopAbandoned gives the stop step, with reason, to each scan waiting at a checkpoint shown
	// before waitingBefore, calling publish once that is saved. Scans whose publish failed are returned too.
	StopAbandoned(ctx context.Context, waitingBefore time.Time, reason string, publish func(Message) error) ([]uuid.UUID, error)
	// Admit starts queued scans, oldest first, while fewer than limit run and the scan's endpoint has
	// capacity, calling publish once they are saved as running. Scans whose publish failed are returned too.
	// A non-nil allow says which endpoints may take a scan now.
	Admit(ctx context.Context, limit int, allow func(endpoint *uuid.UUID) bool, publish func(Message) error) ([]uuid.UUID, error)
	PipelineStore
}

// DBStore is the Postgres Store.
type DBStore struct {
	DB  *bun.DB
	Now func() time.Time
}

// admitLock serialises admission across replicas.
const admitLock = 0x41495343414e // "AISCAN"

// requeueLock serialises the heartbeat reaper across replicas.
const requeueLock = 0x414953524551 // "AISREQ"

func (s *DBStore) Get(ctx context.Context, id uuid.UUID) (*Scan, error) {
	sc := &Scan{}
	if err := s.DB.NewSelect().Model(sc).Where("id = ?", id).Scan(ctx); err != nil {
		return nil, err
	}
	return sc, nil
}

func (s *DBStore) Exists(ctx context.Context, id uuid.UUID) (bool, error) {
	return s.DB.NewSelect().Model((*Scan)(nil)).Where("id = ?", id).Exists(ctx)
}

func (s *DBStore) Analysis(ctx context.Context, id uuid.UUID) (*Analysis, error) {
	a := &Analysis{}
	err := s.DB.NewSelect().Model(a).
		ColumnExpr("a.id, a.commit_hash, a.branch, p.type AS project_type").
		Join(`JOIN project AS p ON p.id = a."projectId"`).
		Where("a.id = ?", id).Scan(ctx)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (s *DBStore) SetSource(ctx context.Context, id uuid.UUID, seq int, commit, sha string, endpoint map[string]any) error {
	res, err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("source_commit = ?", nullIfEmpty(commit)).Set("source_sha256 = ?", sha).
		Set("endpoint = ?", endpoint).Set("heartbeat_at = ?", s.Now()).
		Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
	return checkOne(res, err)
}

func (s *DBStore) Advance(ctx context.Context, id uuid.UUID, seq int, next *Step, status string) error {
	return s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		return s.advance(ctx, tx, id, seq, next, status)
	})
}

func (s *DBStore) advance(ctx context.Context, tx bun.Tx, id uuid.UUID, seq int, next *Step, status string) error {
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
}

func (s *DBStore) Fail(ctx context.Context, id uuid.UUID, seq int, reason string) error {
	if len(reason) > 500 {
		reason = reason[:500]
	}
	return s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		res, err := tx.NewUpdate().Model((*Scan)(nil)).
			Set("status = ?", StatusFailed).Set("failure_reason = ?", reason).
			Set("next_step = NULL").Set("ended_on = ?", s.Now()).
			Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
		if err := checkOne(res, err); err != nil {
			return err
		}
		return s.ended(ctx, tx, id, StatusFailed)
	})
}

// auditEnd audits a scan that failed or that the service stopped itself (the API audits user
// stops). No failure details or source text go in, only the service's fixed stop sentences.
func (s *DBStore) auditEnd(ctx context.Context, tx bun.Tx, id uuid.UUID, status string) error {
	if status != StatusFailed && status != StatusStopped {
		return nil
	}
	var row struct {
		Org     uuid.UUID      `bun:"org"`
		Project sql.NullString `bun:"project"`
		ByUser  bool           `bun:"by_user"`
		Reason  sql.NullString `bun:"reason"`
	}
	err := tx.NewRaw(`SELECT s."organizationId" AS org, p.name AS project, s."stoppedById" IS NOT NULL AS by_user, s.stop_reason AS reason
		FROM ai_scan s LEFT JOIN project p ON p.id = s."projectId" WHERE s.id = ?`, id).Scan(ctx, &row)
	if err != nil {
		return err
	}
	scan := "An AI scan"
	if row.Project.Valid {
		scan += " of project " + row.Project.String
	}
	action, description := "AiScanFailed", scan+" failed."
	if status == StatusStopped {
		if row.ByUser {
			return nil
		}
		action, description = "AiScanStopped", scan+" was stopped."
		if row.Reason.Valid {
			description = scan + " was stopped: " + row.Reason.String
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO log (action, action_class, action_severity, description, created_on, organization_id, "organizationId")
		VALUES (?, 'AiScan', 0, ?, ?, ?, ?)`, action, description, s.Now(), row.Org.String(), row.Org)
	return err
}

func (s *DBStore) Beat(ctx context.Context, id uuid.UUID, seq, attempt int, elapsed time.Duration) (Beat, error) {
	var b Beat
	err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("heartbeat_at = ?", s.Now()).Set("running_ms = running_ms + ?", max(elapsed.Milliseconds(), 0)).
		Where("id = ? AND step_seq = ? AND step_attempt = ? AND status = ?", id, seq, attempt, StatusRunning).
		Returning("stop_requested, running_ms").Scan(ctx, &b.StopRequested, &b.RunningMs)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrStale
	}
	return b, err
}

func (s *DBStore) Claim(ctx context.Context, id uuid.UUID, seq int, staleBefore time.Time) (int, error) {
	var attempt int
	err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("step_attempt = step_attempt + 1").Set("heartbeat_at = ?", s.Now()).
		Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).
		Where("(step_attempt = 0 OR heartbeat_at IS NULL OR heartbeat_at < ?)", staleBefore).
		Returning("step_attempt").Scan(ctx, &attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrStale
	}
	return attempt, err
}

func (s *DBStore) Requeue(ctx context.Context, staleBefore time.Time, publish func(Message) error) ([]uuid.UUID, error) {
	var requeued []uuid.UUID
	err := s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(?)", requeueLock); err != nil {
			return err
		}
		var stale []Scan
		err := tx.NewSelect().Model(&stale).Column("id", "step_seq").
			Where("status = ? AND heartbeat_at < ?", StatusRunning, staleBefore).
			Where("(requeued_at IS NULL OR requeued_at < ?)", staleBefore).
			OrderExpr("heartbeat_at").For("UPDATE SKIP LOCKED").Scan(ctx)
		if err != nil {
			return err
		}
		for _, sc := range stale {
			if _, err := tx.NewUpdate().Model((*Scan)(nil)).Set("requeued_at = ?", s.Now()).
				Where("id = ?", sc.ID).Exec(ctx); err != nil {
				return err
			}
			if err := publish(Message{ScanID: sc.ID, Seq: sc.StepSeq}); err != nil {
				return err
			}
			requeued = append(requeued, sc.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return requeued, nil
}

func (s *DBStore) SaveProgress(ctx context.Context, id uuid.UUID, probe *time.Duration, pp PipelineProgress) error {
	return s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if probe != nil {
			if _, err := tx.NewUpdate().Model((*Scan)(nil)).
				Set("probe_ms = probe_ms || to_jsonb(?::bigint)", probe.Milliseconds()).
				Where("id = ?", id).Exec(ctx); err != nil {
				return err
			}
		}
		sc := &Scan{}
		if err := tx.NewSelect().Model(sc).Where("id = ?", id).For("UPDATE").Scan(ctx); err != nil {
			return err
		}
		now := s.Now()
		var driverMs int64
		err := tx.NewRaw(`SELECT COALESCE(SUM(EXTRACT(EPOCH FROM (COALESCE(answered_on, ?) - created_on)) * 1000), 0)::bigint
			FROM ai_scan_checkpoint WHERE "scanId" = ?`, now, id).Scan(ctx, &driverMs)
		if err != nil {
			return err
		}
		p := buildProgress(sc, driverMs, now, pp)
		_, err = tx.NewUpdate().Model((*Scan)(nil)).Set("progress = ?", &p).Where("id = ?", id).Exec(ctx)
		return err
	})
}

func (s *DBStore) AddTokens(ctx context.Context, id uuid.UUID, input, output int) error {
	_, err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set(`progress = COALESCE(progress, '{}'::jsonb) || jsonb_build_object(
			'inputTokens', COALESCE((progress->>'inputTokens')::bigint, 0) + ?,
			'outputTokens', COALESCE((progress->>'outputTokens')::bigint, 0) + ?,
			'lastResponseAt', ?::text)`, input, output, s.Now().UTC().Format(time.RFC3339Nano)).
		Where("id = ?", id).Exec(ctx)
	return err
}

func (s *DBStore) AddCost(ctx context.Context, id uuid.UUID, usd float64) (float64, error) {
	var total float64
	err := s.DB.NewUpdate().Model((*Scan)(nil)).Set("cost_usd = cost_usd + ?", usd).
		Where("id = ?", id).Returning("cost_usd").Scan(ctx, &total)
	return total, err
}

func (s *DBStore) RequestStop(ctx context.Context, id uuid.UUID, reason string) error {
	_, err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("stop_requested = true").Set("stop_reason = COALESCE(stop_reason, ?)", reason).
		Where("id = ? AND status = ?", id, StatusRunning).Exec(ctx)
	return err
}

func (s *DBStore) Admit(ctx context.Context, limit int, allow func(endpoint *uuid.UUID) bool, publish func(Message) error) ([]uuid.UUID, error) {
	var steps []Message
	err := s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(?)", admitLock); err != nil {
			return err
		}
		running, err := tx.NewSelect().Model((*Scan)(nil)).Where("status = ?", StatusRunning).Count(ctx)
		if err != nil {
			return err
		}
		room := limit - running
		if room <= 0 {
			return nil
		}
		capacity, err := loadCapacity(ctx, tx)
		if err != nil {
			return err
		}
		var queued []Scan
		err = tx.NewSelect().Model(&queued).Column("id", "endpoint", "endpointId", "started_on", "step_seq").
			Where("status = ?", StatusQueued).OrderExpr("created_on, id").For("UPDATE SKIP LOCKED").Scan(ctx)
		if err != nil {
			return err
		}
		for _, q := range queued {
			if len(steps) >= room {
				break
			}
			if allow != nil && !allow(q.EndpointID) {
				continue
			}
			// A scan queued again after a checkpoint answer is under way; only new scans need current consent.
			if q.StartedOn == nil {
				ok, err := repinConsent(ctx, tx, &q)
				if err != nil {
					return err
				}
				if !ok {
					continue
				}
			}
			if !capacity.take(&q) {
				continue
			}
			seq, err := s.start(ctx, tx, &q)
			if err != nil {
				return err
			}
			steps = append(steps, Message{ScanID: q.ID, Seq: seq})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return publishSaved(steps, publish)
}

// publishSaved publishes steps whose transaction has committed, so a worker never reads the row from before it.
// It returns every scan, also when a publish fails: the heartbeat reaper republishes that step.
func publishSaved(steps []Message, publish func(Message) error) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	var errs []error
	for _, m := range steps {
		ids = append(ids, m.ScanID)
		if err := publish(m); err != nil {
			errs = append(errs, fmt.Errorf("scan %s: %w", m.ScanID, err))
		}
	}
	return ids, errors.Join(errs...)
}

// start runs an admitted scan: a new one from its snapshot, an answered one from the step it has next.
func (s *DBStore) start(ctx context.Context, tx bun.Tx, q *Scan) (int, error) {
	now := s.Now()
	up := tx.NewUpdate().Model((*Scan)(nil)).Set("status = ?", StatusRunning).Set("heartbeat_at = ?", now).
		Set("requeued_at = NULL").Where("id = ?", q.ID)
	if q.StartedOn != nil {
		_, err := up.Exec(ctx)
		return q.StepSeq, err
	}
	first := &Step{Kind: StepSnapshot}
	_, err := up.Set("step_seq = 1").Set("next_step = ?", first).Set("step_attempt = 0").
		Set("stage = ?", first.Kind).Set("started_on = ?", now).Exec(ctx)
	return 1, err
}

func checkOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrStale
	}
	return nil
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
