package scan

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/uptrace/bun"
)

// ReaperStore is what the records reaper reads and writes in the scan rows.
type ReaperStore interface {
	// Owners finds which of the given scans still have a row, with the organization of each.
	Owners(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
	// ExpiredRecords lists ended scans that ended before the cutoff and still have a record.
	ExpiredRecords(ctx context.Context, endedBefore time.Time) ([]Scan, error)
	// MarkRecordDeleted sets record_deleted_at, once.
	MarkRecordDeleted(ctx context.Context, id uuid.UUID, at time.Time) error
}

// DefaultRetentionDays is how long a record is kept after its scan ends when nothing else is set.
const DefaultRetentionDays = 90

// RetentionDays reads AI_SCAN_RECORD_RETENTION_DAYS; an invalid value warns and falls back to the default.
func RetentionDays(value string, log logrus.FieldLogger) int {
	if value == "" {
		return DefaultRetentionDays
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		log.WithField("value", value).Warn("AI_SCAN_RECORD_RETENTION_DAYS must be a positive number of days; using the default")
		return DefaultRetentionDays
	}
	return n
}

// Reaper does the service's periodic clean-up of the records volume.
type Reaper struct {
	Store      ReaperStore
	RecordsDir string
	Log        logrus.FieldLogger
	// Retention is how long a record is kept after its scan ends.
	Retention time.Duration
	Now       func() time.Time
}

func (s *DBStore) ExpiredRecords(ctx context.Context, endedBefore time.Time) ([]Scan, error) {
	var rows []Scan
	err := s.DB.NewSelect().Model(&rows).Column("id", "organizationId").
		Where("status IN (?)", bun.List([]string{StatusFinished, StatusStopped, StatusFailed})).
		Where("record_deleted_at IS NULL").
		Where("COALESCE(ended_on, created_on) < ?", endedBefore).
		Scan(ctx)
	return rows, err
}

func (s *DBStore) MarkRecordDeleted(ctx context.Context, id uuid.UUID, at time.Time) error {
	_, err := s.DB.NewUpdate().Model((*Scan)(nil)).Set("record_deleted_at = ?", at).
		Where("id = ?", id).Where("record_deleted_at IS NULL").Exec(ctx)
	return err
}

// ExpireRecords deletes the record and source archive of scans that ended longer than Retention ago,
// keeping their rows. The cutoff is worked out on every run, so a lowered retention applies at once.
func (r *Reaper) ExpireRecords(ctx context.Context) error {
	now := r.Now()
	scans, err := r.Store.ExpiredRecords(ctx, now.Add(-r.Retention))
	if err != nil {
		return err
	}
	for _, sc := range scans {
		// Files first: if marking fails, the next run deletes nothing new and marks again.
		if err := os.RemoveAll(ScanDir(r.RecordsDir, sc.OrganizationID, sc.ID)); err != nil {
			return err
		}
		if err := r.Store.MarkRecordDeleted(ctx, sc.ID, now); err != nil {
			return err
		}
		r.Log.WithFields(logrus.Fields{"scan_id": sc.ID, "organization_id": sc.OrganizationID}).Info("deleted an expired scan record")
	}
	return nil
}

func (s *DBStore) Owners(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	out := map[uuid.UUID]uuid.UUID{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []Scan
	err := s.DB.NewSelect().Model(&rows).Column("id", "organizationId").
		Where("id IN (?)", bun.List(ids)).Scan(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = r.OrganizationID
	}
	return out, nil
}

// SweepOrphans removes scan folders whose scan row is gone, as after a project or organization
// delete, then organization folders left empty. Folders not named like a scan are left alone.
func (r *Reaper) SweepOrphans(ctx context.Context) error {
	type folder struct{ org, scan uuid.UUID }
	var found []folder
	var ids []uuid.UUID
	orgs, err := os.ReadDir(r.RecordsDir)
	if err != nil {
		return err
	}
	for _, o := range orgs {
		org, err := uuid.Parse(o.Name())
		if err != nil || !o.IsDir() {
			continue
		}
		scans, err := os.ReadDir(filepath.Join(r.RecordsDir, o.Name()))
		if err != nil {
			return err
		}
		for _, s := range scans {
			id, err := uuid.Parse(s.Name())
			if err != nil || !s.IsDir() {
				continue
			}
			found = append(found, folder{org, id})
			ids = append(ids, id)
		}
	}
	owners, err := r.Store.Owners(ctx, ids)
	if err != nil {
		return err
	}
	for _, f := range found {
		if owner, ok := owners[f.scan]; ok && owner == f.org {
			continue
		}
		if err := os.RemoveAll(ScanDir(r.RecordsDir, f.org, f.scan)); err != nil {
			return err
		}
		r.Log.WithFields(logrus.Fields{"scan_id": f.scan, "organization_id": f.org}).Info("removed the records of a deleted scan")
	}
	for _, o := range orgs {
		if _, err := uuid.Parse(o.Name()); err == nil && o.IsDir() {
			// Fails, as wanted, while the folder still holds scans.
			_ = os.Remove(filepath.Join(r.RecordsDir, o.Name()))
		}
	}
	return nil
}

// Run expires and sweeps on every tick until ctx ends.
func (r *Reaper) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.ExpireRecords(ctx); err != nil {
			r.Log.WithError(err).Warn("records expiry failed")
		}
		if err := r.SweepOrphans(ctx); err != nil {
			r.Log.WithError(err).Warn("records sweep failed")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
