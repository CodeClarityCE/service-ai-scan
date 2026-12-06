package scan

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/uptrace/bun"
)

// ScanOwners finds which of the given scans still have a row, with the organization of each.
type ScanOwners interface {
	Owners(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
}

// Reaper does the service's periodic clean-up of the records volume.
type Reaper struct {
	Store      ScanOwners
	RecordsDir string
	Log        logrus.FieldLogger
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

// Run sweeps on every tick until ctx ends.
func (r *Reaper) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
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
