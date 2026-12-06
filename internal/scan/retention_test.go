package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// ended inserts a scan in the given status that ended at the given time, with its record folder.
func ended(t *testing.T, s *DBStore, records, status string, at time.Time) (uuid.UUID, string) {
	t.Helper()
	id, org := uuid.New(), uuid.New()
	if _, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, ended_on, "organizationId", "projectId") VALUES (?, 'companion', ?, ?, ?, ?, ?)`,
		id, status, at.Add(-time.Hour), at, org, uuid.New()); err != nil {
		t.Fatal(err)
	}
	dir := ScanDir(records, org, id)
	mkdirs(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "source.tar.gz"), []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	return id, dir
}

func recordDeletedAt(t *testing.T, s *DBStore, id uuid.UUID) *time.Time {
	t.Helper()
	var at *time.Time
	if err := s.DB.QueryRow(`SELECT record_deleted_at FROM ai_scan WHERE id = ?`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestExpireDeletesRecordsOlderThanTheRetentionAndKeepsRows(t *testing.T) {
	s := testStore(t)
	records := t.TempDir()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old, oldDir := ended(t, s, records, StatusFinished, now.Add(-91*24*time.Hour))
	stopped, stoppedDir := ended(t, s, records, StatusStopped, now.Add(-100*24*time.Hour))
	failed, failedDir := ended(t, s, records, StatusFailed, now.Add(-95*24*time.Hour))
	recent, recentDir := ended(t, s, records, StatusFinished, now.Add(-89*24*time.Hour))
	// A waiting scan never expires, however old.
	waiting, waitingDir := ended(t, s, records, StatusWaitingForUser, now.Add(-200*24*time.Hour))

	r := &Reaper{Store: s, RecordsDir: records, Log: logrus.New(), Retention: 90 * 24 * time.Hour, Now: func() time.Time { return now }}
	if err := r.ExpireRecords(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{oldDir, stoppedDir, failedDir} {
		if exists(d) {
			t.Fatalf("expired record %s is still there", d)
		}
	}
	for _, id := range []uuid.UUID{old, stopped, failed} {
		if at := recordDeletedAt(t, s, id); at == nil || !at.Equal(now) {
			t.Fatalf("record_deleted_at of %s is %v, want %v", id, at, now)
		}
	}
	if !exists(recentDir) || !exists(waitingDir) {
		t.Fatal("a record within the retention, or of a waiting scan, was deleted")
	}
	if recordDeletedAt(t, s, recent) != nil || recordDeletedAt(t, s, waiting) != nil {
		t.Fatal("record_deleted_at set on a kept record")
	}
	var rows int
	if err := s.DB.QueryRow(`SELECT count(*) FROM ai_scan`).Scan(&rows); err != nil || rows != 5 {
		t.Fatalf("scan rows after expiry: %d, %v", rows, err)
	}

	// Lowering the retention expires older records at the next run; the date of earlier ones stays.
	later := now.Add(time.Minute)
	r.Retention, r.Now = 30*24*time.Hour, func() time.Time { return later }
	if err := r.ExpireRecords(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exists(recentDir) || recordDeletedAt(t, s, recent) == nil {
		t.Fatal("lowering the retention did not expire an older record")
	}
	if at := recordDeletedAt(t, s, old); !at.Equal(now) {
		t.Fatalf("an earlier deletion date moved to %v", at)
	}
}

func TestRetentionDaysFromEnv(t *testing.T) {
	for _, c := range []struct {
		value string
		want  int
	}{{"", 90}, {"30", 30}, {"0", 90}, {"-4", 90}, {"soon", 90}} {
		if got := RetentionDays(c.value, logrus.New()); got != c.want {
			t.Fatalf("RetentionDays(%q) = %d, want %d", c.value, got, c.want)
		}
	}
}
