package records

import (
	"archive/tar"
	"context"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/sirupsen/logrus"
)

// Scans reads a scan row.
type Scans interface {
	Get(ctx context.Context, id uuid.UUID) (*scan.Scan, error)
}

// Server streams GET /records/<orgId>/<scanId> as a .tar.zst of the record and source archive.
type Server struct {
	Store      Scans
	RecordsDir string
	Key        []byte
	Log        logrus.FieldLogger
	Now        func() time.Time
}

func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	parts := strings.Split(strings.TrimPrefix(req.URL.Path, "/"), "/")
	if req.Method != http.MethodGet || len(parts) != 3 || parts[0] != "records" {
		http.NotFound(w, req)
		return
	}
	org, err1 := uuid.Parse(parts[1])
	id, err2 := uuid.Parse(parts[2])
	if err1 != nil || err2 != nil {
		http.NotFound(w, req)
		return
	}
	token, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if !Verify(s.Key, token, org, id, s.Now()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	log := s.Log.WithFields(logrus.Fields{"scan_id": id, "organization_id": org})
	sc, err := s.Store.Get(req.Context(), id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && sc.OrganizationID != org) {
		http.NotFound(w, req)
		return
	}
	if err != nil {
		log.WithError(err).Warn("record download: reading the scan failed")
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	if sc.RecordDeletedAt != nil {
		http.Error(w, "record deleted", http.StatusGone)
		return
	}
	dir := scan.ScanDir(s.RecordsDir, org, id)
	if _, err := os.Stat(dir); err != nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/zstd")
	start := time.Now()
	n, err := writeArchive(w, dir, "ai-scan-"+id.String())
	if err != nil {
		// Headers are sent: the client sees a cut stream, which fails the archive.
		log.WithError(err).Warn("record download cut short")
		return
	}
	log.WithFields(logrus.Fields{"bytes": n, "duration_ms": time.Since(start).Milliseconds()}).Info("record downloaded")
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// writeArchive streams every regular file under dir into a tar.zst, names prefixed with root.
func writeArchive(w io.Writer, dir, root string) (int64, error) {
	c := &counter{w: w}
	zw, err := zstd.NewWriter(c)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(zw)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: root + "/" + filepath.ToSlash(rel), Mode: 0o600, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(path) // #nosec G304 -- a file under the scan's own folder
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		// A record still being written may grow; take the size the header announced.
		_, err = io.CopyN(tw, f, info.Size())
		return err
	})
	if err == nil {
		err = tw.Close()
	}
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	return c.n, err
}
