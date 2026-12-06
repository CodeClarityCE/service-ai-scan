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

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Join(p, "record"), 0o750); err != nil {
			t.Fatal(err)
		}
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestSweepRemovesRecordFoldersWithNoScanRow(t *testing.T) {
	s := testStore(t)
	records := t.TempDir()
	org, otherOrg, goneOrg := uuid.New(), uuid.New(), uuid.New()
	kept := uuid.New()
	if _, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId") VALUES (?, 'companion', 'finished', ?, ?, ?)`,
		kept, time.Now(), org, uuid.New()); err != nil {
		t.Fatal(err)
	}
	keptDir := ScanDir(records, org, kept)
	deletedDir := ScanDir(records, org, uuid.New())
	// The same scan id under another organization is not that scan's folder.
	wrongOrgDir := ScanDir(records, otherOrg, kept)
	goneOrgDir := filepath.Join(records, goneOrg.String())
	stranger := filepath.Join(records, "lost+found")
	mkdirs(t, keptDir, deletedDir, wrongOrgDir, ScanDir(records, goneOrg, uuid.New()), stranger)

	r := &Reaper{Store: s, RecordsDir: records, Log: logrus.New()}
	if err := r.SweepOrphans(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !exists(keptDir) {
		t.Fatal("the folder of a scan that still exists was removed")
	}
	if exists(deletedDir) || exists(wrongOrgDir) {
		t.Fatal("a folder with no scan row is still there")
	}
	if exists(goneOrgDir) {
		t.Fatal("an organization folder left empty is still there")
	}
	if !exists(stranger) {
		t.Fatal("a folder that is not a scan's was removed")
	}
}
