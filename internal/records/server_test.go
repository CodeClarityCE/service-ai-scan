package records

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/sirupsen/logrus"
)

type fakeScans map[uuid.UUID]*scan.Scan

func (f fakeScans) Get(_ context.Context, id uuid.UUID) (*scan.Scan, error) {
	if sc, ok := f[id]; ok {
		return sc, nil
	}
	return nil, sql.ErrNoRows
}

type harness struct {
	srv     *httptest.Server
	key     []byte
	now     time.Time
	org     uuid.UUID
	scanID  uuid.UUID
	scans   fakeScans
	records string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{key: bytes.Repeat([]byte{7}, 32), now: time.Now(), org: uuid.New(), scanID: uuid.New(), scans: fakeScans{}, records: t.TempDir()}
	h.scans[h.scanID] = &scan.Scan{ID: h.scanID, OrganizationID: h.org, Status: scan.StatusFinished}
	dir := scan.ScanDir(h.records, h.org, h.scanID)
	if err := os.MkdirAll(filepath.Join(dir, "record"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"record/scan.json": `{"format":"x"}`, "record/events.jsonl": "{}\n", "source.tar.gz": "gzipped source"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{Store: h.scans, RecordsDir: h.records, Key: h.key, Log: logrus.New(), Now: func() time.Time { return h.now }}
	h.srv = httptest.NewServer(s)
	t.Cleanup(h.srv.Close)
	return h
}

func (h *harness) get(t *testing.T, org, id uuid.UUID, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/records/"+org.String()+"/"+id.String(), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func (h *harness) token(org, id uuid.UUID) string {
	return Sign(h.key, org, id, h.now.Add(time.Minute))
}

func TestServerStreamsTheRecordAndSourceArchive(t *testing.T) {
	h := newHarness(t)
	res := h.get(t, h.org, h.scanID, h.token(h.org, h.scanID))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/zstd" {
		t.Fatalf("content type %q", ct)
	}
	zr, err := zstd.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	got := map[string]string{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[hdr.Name] = string(b)
	}
	prefix := "ai-scan-" + h.scanID.String() + "/"
	want := map[string]string{prefix + "record/scan.json": `{"format":"x"}`, prefix + "record/events.jsonl": "{}\n", prefix + "source.tar.gz": "gzipped source"}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(got) != len(want) {
		t.Fatalf("archive holds %v", names)
	}
	for n, body := range want {
		if got[n] != body {
			t.Fatalf("%s = %q, archive holds %v", n, got[n], names)
		}
	}
}

func TestServerRefusesMissingOrForeignTokens(t *testing.T) {
	h := newHarness(t)
	other := uuid.New()
	for name, token := range map[string]string{
		"none":       "",
		"garbage":    "not-a-token",
		"other scan": h.token(h.org, other),
		"expired":    Sign(h.key, h.org, h.scanID, h.now.Add(-time.Second)),
	} {
		if res := h.get(t, h.org, h.scanID, token); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s token: status %d", name, res.StatusCode)
		}
	}
}

func TestServerAnswersNotFoundAndGone(t *testing.T) {
	h := newHarness(t)
	unknown := uuid.New()
	if res := h.get(t, h.org, unknown, h.token(h.org, unknown)); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown scan: status %d", res.StatusCode)
	}
	// A scan of another organization is not found, even with a token signed for that pair.
	otherOrg := uuid.New()
	if res := h.get(t, otherOrg, h.scanID, h.token(otherOrg, h.scanID)); res.StatusCode != http.StatusNotFound {
		t.Fatalf("other organization: status %d", res.StatusCode)
	}
	deleted := h.now.Add(-time.Hour)
	h.scans[h.scanID].RecordDeletedAt = &deleted
	res := h.get(t, h.org, h.scanID, h.token(h.org, h.scanID))
	if res.StatusCode != http.StatusGone {
		t.Fatalf("deleted record: status %d", res.StatusCode)
	}
	if b, _ := io.ReadAll(res.Body); strings.Contains(string(b), h.records) {
		t.Fatal("the answer names the records path")
	}
}

func TestServerOnlyServesRecordPaths(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/", "/records/" + h.org.String(), "/records/x/y", "/records/" + h.org.String() + "/" + h.scanID.String() + "/extra"} {
		res, err := http.Get(h.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d", p, res.StatusCode)
		}
	}
}
