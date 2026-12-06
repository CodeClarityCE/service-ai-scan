package scan

import (
	"context"
	"fmt"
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

func TestAdmitResumesAnAnsweredScanOnlyWhenItsEndpointHasRoom(t *testing.T) {
	s := testStore(t)
	ep := addEndpointRow(t, s, "ollama", "http://gpu.lan:11434", 1)
	busy := uuid.New()
	_, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId", "endpointId")
		VALUES (?, 'companion', 'running', now(), ?, ?, ?)`, busy, uuid.New(), uuid.New(), ep)
	if err != nil {
		t.Fatal(err)
	}
	// The API's answer queues the scan again with the apply step next.
	answered, started := uuid.New(), time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	_, err = s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, started_on, step_seq, next_step, stage, "organizationId", "projectId", "endpointId")
		VALUES (?, 'companion', 'queued', ?, ?, 5, '{"kind":"apply","checkpointId":"c1"}', 'apply', ?, ?, ?)`,
		answered, started, started, uuid.New(), uuid.New(), ep)
	if err != nil {
		t.Fatal(err)
	}
	var sent []Message
	publish := func(m Message) error { sent = append(sent, m); return nil }

	if _, err := s.Admit(context.Background(), 10, nil, publish); err != nil {
		t.Fatal(err)
	}
	if st := status(t, s, answered); st != StatusQueued || len(sent) != 0 {
		t.Fatalf("an answered scan ran past its endpoint's capacity: %s, %v", st, sent)
	}

	if _, err := s.DB.Exec(`UPDATE ai_scan SET status = 'finished' WHERE id = ?`, busy); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Admit(context.Background(), 10, nil, publish); err != nil {
		t.Fatal(err)
	}
	sc, _ := s.Get(context.Background(), answered)
	if sc.Status != StatusRunning || sc.StepSeq != 5 || sc.NextStep == nil || sc.NextStep.Kind != "apply" || !sc.StartedOn.Equal(started) {
		t.Fatalf("resumed as %s seq %d step %+v started %v", sc.Status, sc.StepSeq, sc.NextStep, sc.StartedOn)
	}
	if len(sent) != 1 || sent[0] != (Message{ScanID: answered, Seq: 5}) {
		t.Fatalf("published %v", sent)
	}
}

// addConsent records a consent to the endpoint's model and base URL under a text version.
func addConsent(t *testing.T, s *DBStore, endpoint uuid.UUID, version int, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := s.DB.Exec(`INSERT INTO ai_scan_endpoint_consent (id, given_on, provider, model, base_url, text_version, text_hash, "endpointId")
		VALUES (?, ?, 'anthropic', 'm', 'https://api.anthropic.com', ?, 'h', ?)`, id, at, version, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// queueHosted queues a scan that froze the hosted endpoint under a consent; started marks an answered one.
func queueHosted(t *testing.T, s *DBStore, endpoint, consent uuid.UUID, started bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	frozen := fmt.Sprintf(`{"id":%q,"kind":"anthropic","model":"m","baseUrl":"https://api.anthropic.com","maxConcurrentScans":4,"consentId":%q}`, endpoint, consent)
	var startedOn any
	seq, next := 0, any(nil)
	if started {
		startedOn, seq, next = time.Now(), 3, `{"kind":"apply","checkpointId":"c1"}`
	}
	_, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, started_on, step_seq, next_step, "organizationId", "projectId", "endpointId", endpoint)
		VALUES (?, 'companion', 'queued', now(), ?, ?, ?, ?, ?, ?, ?)`, id, startedOn, seq, next, uuid.New(), uuid.New(), endpoint, frozen)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestAdmitHoldsAFreshHostedScanUntilItsConsentIsCurrent(t *testing.T) {
	s := testStore(t)
	ep := addEndpointRow(t, s, "anthropic", "https://api.anthropic.com", 4)
	old := addConsent(t, s, ep, ConsentTextVersion-1, time.Now().Add(-time.Hour))
	fresh := queueHosted(t, s, ep, old, false)
	answered := queueHosted(t, s, ep, old, true)

	admitAll(t, s)
	if st := status(t, s, fresh); st != StatusQueued {
		t.Fatalf("a scan started under an outdated consent text: %s", st)
	}
	if st := status(t, s, answered); st != StatusRunning {
		t.Fatalf("a scan already under way was held for its consent: %s", st)
	}

	renewed := addConsent(t, s, ep, ConsentTextVersion, time.Now())
	admitAll(t, s)
	sc, _ := s.Get(context.Background(), fresh)
	if sc.Status != StatusRunning || sc.Endpoint["consentId"] != renewed.String() {
		t.Fatalf("after renewal: %s under consent %v", sc.Status, sc.Endpoint["consentId"])
	}
}

func TestAdmitHoldsAFreshHostedScanWhoseConsentWasWithdrawn(t *testing.T) {
	s := testStore(t)
	ep := addEndpointRow(t, s, "anthropic", "https://api.anthropic.com", 4)
	c := addConsent(t, s, ep, ConsentTextVersion, time.Now())
	if _, err := s.DB.Exec(`UPDATE ai_scan_endpoint_consent SET withdrawn_on = now() WHERE id = ?`, c); err != nil {
		t.Fatal(err)
	}
	fresh := queueHosted(t, s, ep, c, false)

	admitAll(t, s)
	if st := status(t, s, fresh); st != StatusQueued {
		t.Fatalf("a scan started under a withdrawn consent: %s", st)
	}
}
