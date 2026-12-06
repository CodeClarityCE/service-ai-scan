package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// NotificationCheckpoint is the content type of the notification telling a starter a checkpoint waits.
const NotificationCheckpoint = "ai_scan_checkpoint"

// checkpointContent is the stored content of a checkpoint notification.
type checkpointContent struct {
	OrganizationID uuid.UUID `json:"organization_id"`
	ProjectID      uuid.UUID `json:"project_id"`
	ProjectName    string    `json:"project_name"`
	ScanID         uuid.UUID `json:"ai_scan_id"`
	CheckpointID   uuid.UUID `json:"checkpoint_id"`
	Kind           string    `json:"kind"`
	WaitingSince   time.Time `json:"waiting_since"`
}

// notifyWaiting tells the scan's starter, and nobody else, that cp waits for an answer.
// A scan whose starter's account is gone notifies nobody.
func notifyWaiting(ctx context.Context, tx bun.Tx, cp *Checkpoint) error {
	var row struct {
		Org     uuid.UUID      `bun:"org"`
		Project uuid.UUID      `bun:"project"`
		Name    sql.NullString `bun:"name"`
		Starter *uuid.UUID     `bun:"starter"`
	}
	err := tx.NewRaw(`SELECT s."organizationId" AS org, s."projectId" AS project, p.name AS name, s."createdById" AS starter
		FROM ai_scan s LEFT JOIN project p ON p.id = s."projectId" WHERE s.id = ?`, cp.ScanID).Scan(ctx, &row)
	if err != nil || row.Starter == nil {
		return err
	}
	content, err := json.Marshal(checkpointContent{
		OrganizationID: row.Org, ProjectID: row.Project, ProjectName: row.Name.String,
		ScanID: cp.ScanID, CheckpointID: cp.ID, Kind: cp.Kind, WaitingSince: cp.CreatedOn,
	})
	if err != nil {
		return err
	}
	var id uuid.UUID
	err = tx.NewRaw(`INSERT INTO notification (title, description, content, type, content_type) VALUES (?, ?, ?::jsonb, 'info', ?) RETURNING id`,
		"AI scan waiting for you",
		"The AI scan of "+row.Name.String+" is waiting for your answer at its "+cp.Kind+" checkpoint.",
		string(content), NotificationCheckpoint).Scan(ctx, &id)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO notification_users_user ("notificationId", "userId") VALUES (?, ?)`, id, *row.Starter)
	return err
}

// ended runs in the transaction that ends a scan: it closes a checkpoint nobody answered,
// removes its notification, and audits the end.
func (s *DBStore) ended(ctx context.Context, tx bun.Tx, id uuid.UUID, status string) error {
	if status != StatusFinished && status != StatusStopped && status != StatusFailed {
		return nil
	}
	if _, err := tx.NewUpdate().Model((*Checkpoint)(nil)).Set("status = ?", CheckpointUnanswered).
		Where(`"scanId" = ? AND status = ?`, id, CheckpointWaiting).Exec(ctx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notification WHERE content_type = ? AND content->>'ai_scan_id' = ?`,
		NotificationCheckpoint, id.String()); err != nil {
		return err
	}
	return s.auditEnd(ctx, tx, id, status)
}

func (s *DBStore) StopAbandoned(ctx context.Context, waitingBefore time.Time, reason string, publish func(Message) error) ([]uuid.UUID, error) {
	var stopped []uuid.UUID
	err := s.DB.RunInTx(ctx, &sql.TxOptions{}, func(ctx context.Context, tx bun.Tx) error {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(?)", requeueLock); err != nil {
			return err
		}
		var waiting []Scan
		err := tx.NewSelect().Model(&waiting).Column("id", "step_seq").
			Where("status = ?", StatusWaitingForUser).
			Where(`EXISTS (SELECT 1 FROM ai_scan_checkpoint c WHERE c."scanId" = s.id AND c.status = ? AND c.created_on < ?)`,
				CheckpointWaiting, waitingBefore).
			For("UPDATE SKIP LOCKED").Scan(ctx)
		if err != nil {
			return err
		}
		// The same move as the API's stop of a waiting scan.
		for _, sc := range waiting {
			_, err := tx.NewUpdate().Model((*Scan)(nil)).
				Set("status = ?", StatusRunning).Set("step_seq = step_seq + 1").
				Set("next_step = ?", &Step{Kind: StepStop}).Set("stage = ?", StepStop).
				Set("stop_requested = true").Set("stop_reason = ?", reason).
				Set("heartbeat_at = ?", s.Now()).Set("step_attempt = 0").Set("requeued_at = NULL").
				Where("id = ?", sc.ID).Exec(ctx)
			if err != nil {
				return err
			}
			if err := publish(Message{ScanID: sc.ID, Seq: sc.StepSeq + 1}); err != nil {
				return err
			}
			stopped = append(stopped, sc.ID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return stopped, nil
}
