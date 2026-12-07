package scan

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// starter is the user the attention tests start scans as.
var starter = uuid.MustParse("0b6f3c1e-7a2d-4e59-8c41-2d9a5e7f1b30")

// sentNotification is a notification row as one user sees it.
type sentNotification struct {
	UserID      uuid.UUID `bun:"user_id"`
	Title       string    `bun:"title"`
	Description string    `bun:"description"`
	ContentType string    `bun:"content_type"`
	ScanID      string    `bun:"scan_id"`
	Checkpoint  string    `bun:"checkpoint_id"`
	Kind        string    `bun:"kind"`
}

func (d *dbHarness) notifications(t *testing.T) []sentNotification {
	t.Helper()
	var rows []sentNotification
	err := d.db.DB.NewRaw(`SELECT u."userId" AS user_id, n.title, n.description, n.content_type,
		n.content->>'ai_scan_id' AS scan_id, n.content->>'checkpoint_id' AS checkpoint_id, n.content->>'kind' AS kind
		FROM notification n JOIN notification_users_user u ON u."notificationId" = n.id ORDER BY n.title`).Scan(context.Background(), &rows)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// startedBy names the scan's starter and its project.
func (d *dbHarness) startedBy(t *testing.T, user uuid.UUID) {
	t.Helper()
	d.exec(t, `UPDATE ai_scan SET "createdById" = ? WHERE id = ?`, user, d.scan)
	d.exec(t, `UPDATE project SET name = 'shop' WHERE id = (SELECT "projectId" FROM ai_scan WHERE id = ?)`, d.scan)
}

func (d *dbHarness) waitingCheckpoint(t *testing.T) Checkpoint {
	t.Helper()
	var cp Checkpoint
	if err := d.db.DB.NewSelect().Model(&cp).Where(`"scanId" = ? AND status = 'waiting'`, d.scan).Scan(context.Background()); err != nil {
		t.Fatalf("no waiting checkpoint: %v", err)
	}
	return cp
}

func TestWaitingCheckpointNotifiesItsStarterOnce(t *testing.T) {
	d := newDBHarness(t, twoTurns)
	d.startedBy(t, starter)
	d.admit(t)
	d.run(t)

	if sc := d.get(t); sc.Status != StatusWaitingForUser {
		t.Fatalf("scan %s, want waiting", sc.Status)
	}
	cp := d.waitingCheckpoint(t)
	got := d.notifications(t)
	want := sentNotification{
		UserID: starter, Title: "AI scan waiting for you", ContentType: "ai_scan_checkpoint",
		Description: "The AI scan of shop is waiting for your answer at its recon checkpoint.",
		ScanID:      d.scan.String(), Checkpoint: cp.ID.String(), Kind: "recon",
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("notifications %+v\nwant one %+v", got, want)
	}
}

func TestStoppingAWaitingScanClosesItsCheckpointAndRemovesTheNotification(t *testing.T) {
	d := newDBHarness(t, twoTurns)
	d.startedBy(t, starter)
	d.admit(t)
	d.run(t)
	cp := d.waitingCheckpoint(t)

	d.stopWaiting(t)
	d.run(t)

	if sc := d.get(t); sc.Status != StatusStopped {
		t.Fatalf("scan %s, want stopped", sc.Status)
	}
	if got := d.notifications(t); len(got) != 0 {
		t.Fatalf("notifications left: %+v", got)
	}
	closed, err := d.db.Checkpoint(context.Background(), d.scan, cp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if closed.Status != CheckpointUnanswered || closed.AnsweredOn != nil {
		t.Fatalf("checkpoint %s answered %v, want unanswered", closed.Status, closed.AnsweredOn)
	}
}

func TestAScanWaitingThirtyDaysIsStoppedWithTheReason(t *testing.T) {
	d := newDBHarness(t, twoTurns)
	d.startedBy(t, starter)
	d.admit(t)
	d.run(t)

	d.clock.Add(MaxWaiting - time.Minute)
	d.reaper().Once(context.Background())
	if sc := d.get(t); sc.Status != StatusWaitingForUser || len(d.queue) != 0 {
		t.Fatalf("scan %s with %d messages before 30 days", sc.Status, len(d.queue))
	}

	d.clock.Add(2 * time.Minute)
	d.reaper().Once(context.Background())
	d.run(t)

	sc := d.get(t)
	if sc.Status != StatusStopped || sc.StopReason == nil || *sc.StopReason != "No answer for 30 days." {
		t.Fatalf("scan %s, reason %v", sc.Status, sc.StopReason)
	}
	if got := d.notifications(t); len(got) != 0 {
		t.Fatalf("checkpoint notification left: %+v", got)
	}
	if got := auditLog(t, d.db, d.scan); len(got) != 1 || got[0] != "AiScanStopped: An AI scan of project shop was stopped: No answer for 30 days." {
		t.Fatalf("audit %q", got)
	}
}

func TestStopAbandonedPublishesOnlyOnceTheStopIsSaved(t *testing.T) {
	d := newDBHarness(t, twoTurns)
	d.startedBy(t, starter)
	d.admit(t)
	d.run(t)

	got, err := d.db.StopAbandoned(context.Background(), d.clock.Now().Add(time.Minute), ReasonNoAnswer, seesStep(d.db))
	if err != nil || len(got) != 1 {
		t.Fatalf("stopped %v: %v", got, err)
	}
}
