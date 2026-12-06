package scan

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// addEndpointRow inserts an endpoint of the given kind and capacity for a new organization.
func addEndpointRow(t *testing.T, s *DBStore, kind, baseURL string, maxScans int) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := s.DB.Exec(`INSERT INTO ai_scan_endpoint (id, name, kind, model, base_url, max_concurrent_scans, created_on, "organizationId")
		VALUES (?, 'Lab', ?, 'm', ?, ?, now(), ?)`, id, kind, baseURL, maxScans, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func status(t *testing.T, s *DBStore, id uuid.UUID) string {
	t.Helper()
	sc, err := s.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return sc.Status
}

func admitAll(t *testing.T, s *DBStore) []uuid.UUID {
	t.Helper()
	got, err := s.Admit(context.Background(), 10, nil, func(Message) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAdmitStartsAFreeEndpointBeforeAnOlderFullOne(t *testing.T) {
	s := testStore(t)
	full := addEndpointRow(t, s, "ollama", "http://gpu-a.lan:11434", 1)
	free := addEndpointRow(t, s, "ollama", "http://gpu-b.lan:11434", 1)
	queueOn(t, s, full, time.Now().Add(-time.Hour))
	admitAll(t, s)
	older := queueOn(t, s, full, time.Now().Add(-time.Minute))
	newer := queueOn(t, s, free, time.Now())

	admitAll(t, s)

	if st := status(t, s, older); st != StatusQueued {
		t.Fatalf("a scan on a full endpoint started: %s", st)
	}
	if st := status(t, s, newer); st != StatusRunning {
		t.Fatalf("a scan on a free endpoint did not start: %s", st)
	}
}

func TestAdmitSharesAnOllamaBaseURLAcrossOrganizationsAtTheSmallestLimit(t *testing.T) {
	s := testStore(t)
	roomy := addEndpointRow(t, s, "ollama", "HTTP://GPU.lan:11434/", 3)
	tight := addEndpointRow(t, s, "ollama", "http://gpu.lan:11434", 1)
	for i := 0; i < 2; i++ {
		queueOn(t, s, roomy, time.Now().Add(time.Duration(i)*time.Second))
		queueOn(t, s, tight, time.Now().Add(time.Duration(i)*time.Second))
	}

	if got := admitAll(t, s); len(got) != 1 {
		t.Fatalf("admitted %d scans on one Ollama server limited to 1", len(got))
	}
	if got := admitAll(t, s); len(got) != 0 {
		t.Fatalf("admitted %d more while the server is full", len(got))
	}
}

func TestAdmitCountsOtherKindsPerEndpointRow(t *testing.T) {
	s := testStore(t)
	a := addEndpointRow(t, s, "anthropic", "https://api.anthropic.com", 2)
	b := addEndpointRow(t, s, "anthropic", "https://api.anthropic.com", 2)
	for i := 0; i < 3; i++ {
		queueOn(t, s, a, time.Now().Add(time.Duration(i)*time.Second))
		queueOn(t, s, b, time.Now().Add(time.Duration(i)*time.Second))
	}

	if got := admitAll(t, s); len(got) != 4 {
		t.Fatalf("admitted %d, want 2 per endpoint row", len(got))
	}
}

func TestAdmitCountsRunningScansByTheEndpointTheyFroze(t *testing.T) {
	s := testStore(t)
	ep := addEndpointRow(t, s, "ollama", "http://gpu.lan:11434", 1)
	// A running scan whose row is gone still holds the server it froze.
	_, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId", endpoint)
		VALUES (?, 'companion', 'running', now(), ?, ?, ?)`, uuid.New(), uuid.New(), uuid.New(),
		`{"kind":"ollama","baseUrl":"http://gpu.lan:11434/"}`)
	if err != nil {
		t.Fatal(err)
	}
	queueOn(t, s, ep, time.Now())

	if got := admitAll(t, s); len(got) != 0 {
		t.Fatalf("admitted %d onto a server already running its limit", len(got))
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"http://gpu.lan:11434":     "http://gpu.lan:11434",
		"HTTP://GPU.Lan:11434/":    "http://gpu.lan:11434",
		"http://gpu.lan:80/":       "http://gpu.lan",
		"https://gpu.lan:443/v1/":  "https://gpu.lan/v1",
		"https://user@gpu.lan/x//": "https://gpu.lan/x",
		"not a url":                "not a url",
	} {
		if got := normalizeBaseURL(in); got != want {
			t.Errorf("normalizeBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
}
