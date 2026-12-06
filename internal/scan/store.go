package scan

import (
	"context"
	"database/sql"
	"errors"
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
	Heartbeat(ctx context.Context, id uuid.UUID) error
	// Admit starts queued scans while fewer than limit run, calling publish inside the transaction.
	Admit(ctx context.Context, limit int, publish func(Message) error) ([]uuid.UUID, error)
}

// DBStore is the Postgres Store.
type DBStore struct {
	DB  *bun.DB
	Now func() time.Time
}

// admitLock serialises admission across replicas.
const admitLock = 0x41495343414e // "AISCAN"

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
	q := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("step_seq = step_seq + 1").Set("next_step = ?", next).Set("status = ?", status).
		Set("heartbeat_at = ?", s.Now())
	if next != nil {
		q = q.Set("stage = ?", next.Kind)
	} else {
		q = q.Set("ended_on = ?", s.Now())
	}
	res, err := q.Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
	return checkOne(res, err)
}

func (s *DBStore) Fail(ctx context.Context, id uuid.UUID, seq int, reason string) error {
	if len(reason) > 500 {
		reason = reason[:500]
	}
	res, err := s.DB.NewUpdate().Model((*Scan)(nil)).
		Set("status = ?", StatusFailed).Set("failure_reason = ?", reason).
		Set("next_step = NULL").Set("ended_on = ?", s.Now()).
		Where("id = ? AND step_seq = ? AND status = ?", id, seq, StatusRunning).Exec(ctx)
	return checkOne(res, err)
}

func (s *DBStore) Heartbeat(ctx context.Context, id uuid.UUID) error {
	_, err := s.DB.NewUpdate().Model((*Scan)(nil)).Set("heartbeat_at = ?", s.Now()).Where("id = ?", id).Exec(ctx)
	return err
}

func (s *DBStore) Admit(ctx context.Context, limit int, publish func(Message) error) ([]uuid.UUID, error) {
	var admitted []uuid.UUID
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
		var queued []Scan
		err = tx.NewSelect().Model(&queued).Column("id").Where("status = ?", StatusQueued).
			OrderExpr("created_on, id").Limit(room).For("UPDATE SKIP LOCKED").Scan(ctx)
		if err != nil {
			return err
		}
		first := &Step{Kind: StepSnapshot}
		for _, q := range queued {
			now := s.Now()
			if _, err := tx.NewUpdate().Model((*Scan)(nil)).
				Set("status = ?", StatusRunning).Set("step_seq = 1").Set("next_step = ?", first).
				Set("stage = ?", first.Kind).Set("started_on = ?", now).Set("heartbeat_at = ?", now).
				Where("id = ?", q.ID).Exec(ctx); err != nil {
				return err
			}
			// A message for a scan whose admission then rolls back is dropped as stale.
			if err := publish(Message{ScanID: q.ID, Seq: 1}); err != nil {
				return err
			}
			admitted = append(admitted, q.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return admitted, nil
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
