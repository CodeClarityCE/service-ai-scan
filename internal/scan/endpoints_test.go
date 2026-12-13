package scan

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/netguard"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
)

// stubOllama serves the preflight calls with the given num_ctx for the tag qwen4-35b-a3b-scan:128k.
func stubOllama(t *testing.T, numCtx int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			_, _ = io.WriteString(w, `{"version":"0.13.1"}`)
		case "/api/tags":
			_, _ = io.WriteString(w, `{"models":[{"name":"qwen4-35b-a3b-scan:128k"}]}`)
		case "/api/show":
			_ = json.NewEncoder(w).Encode(map[string]string{"parameters": "num_ctx " + strconv.Itoa(numCtx) + "\n"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func addEndpoint(t *testing.T, s *DBStore, baseURL string, removed bool) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := s.DB.Exec(`INSERT INTO ai_scan_endpoint (id, name, kind, model, base_url, context_length, removed, created_on, "organizationId")
		VALUES (?, 'Lab', 'ollama', 'qwen4-35b-a3b-scan:128k', ?, 131072, ?, now(), ?)`, id, baseURL, removed, uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func endpointStatus(t *testing.T, s *DBStore, id uuid.UUID) (string, string, bool) {
	t.Helper()
	var status string
	var errText *string
	var checked *time.Time
	if err := s.DB.QueryRow(`SELECT status, status_error, checked_at FROM ai_scan_endpoint WHERE id = ?`, id).Scan(&status, &errText, &checked); err != nil {
		t.Fatal(err)
	}
	e := ""
	if errText != nil {
		e = *errText
	}
	return status, e, checked != nil
}

func queueOn(t *testing.T, s *DBStore, endpoint uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	_, err := s.DB.Exec(`INSERT INTO ai_scan (id, mode, status, created_on, "organizationId", "projectId", "endpointId") VALUES (?, 'companion', 'queued', ?, ?, ?, ?)`,
		id, at, uuid.New(), uuid.New(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func loopbackPolicy() netguard.Policy {
	return netguard.Policy{AllowedPrivateHosts: []string{"127.0.0.1"}, Timeout: 5 * time.Second}
}

func testPreflight(s *DBStore, p netguard.Policy) *Preflight {
	return &Preflight{Store: s, Check: OllamaCheck(p), Log: logrus.New(), Now: time.Now, RecheckAfter: time.Minute}
}

func TestPreflightStoresEachEndpointsStatus(t *testing.T) {
	s := testStore(t)
	good := addEndpoint(t, s, stubOllama(t, 131072).URL, false)
	small := addEndpoint(t, s, stubOllama(t, 32768).URL, false)
	down := addEndpoint(t, s, "http://127.0.0.1:1", false)
	removed := addEndpoint(t, s, stubOllama(t, 131072).URL, true)

	testPreflight(s, loopbackPolicy()).CheckAll(context.Background())

	if st, e, checked := endpointStatus(t, s, good); st != "ok" || e != "" || !checked {
		t.Fatalf("good endpoint: %s %q %v", st, e, checked)
	}
	if st, e, _ := endpointStatus(t, s, small); st != "failing" || !strings.Contains(e, "32768") || !strings.Contains(e, "131072") {
		t.Fatalf("small context: %s %q", st, e)
	}
	if st, e, _ := endpointStatus(t, s, down); st != "failing" || !strings.Contains(e, "unreachable") {
		t.Fatalf("unreachable: %s %q", st, e)
	}
	if st, _, checked := endpointStatus(t, s, removed); st != "unchecked" || checked {
		t.Fatalf("a removed endpoint was checked: %s", st)
	}
}

func TestPreflightRefusesAHostnameThatResolvesPrivately(t *testing.T) {
	s := testStore(t)
	srv := stubOllama(t, 131072)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	id := addEndpoint(t, s, "http://localhost:"+port, false)

	testPreflight(s, loopbackPolicy()).CheckAll(context.Background())

	if st, e, _ := endpointStatus(t, s, id); st != "failing" || !strings.Contains(e, "AI_SCAN_ALLOWED_PRIVATE_HOSTS") {
		t.Fatalf("got %s %q", st, e)
	}
}

func TestAdmitterChecksTheEndpointBeforeEachScan(t *testing.T) {
	s := testStore(t)
	failing := addEndpoint(t, s, stubOllama(t, 8192).URL, false)
	good := addEndpoint(t, s, stubOllama(t, 131072).URL, false)
	older := queueOn(t, s, failing, time.Now().Add(-time.Minute))
	newer := queueOn(t, s, good, time.Now())

	a := &Admitter{
		Store: s, Endpoints: s, Preflight: testPreflight(s, loopbackPolicy()),
		Publish: func(Message) error { return nil }, Log: logrus.New(), Replicas: 2,
		Consumers: func() (int, error) { return 2, nil }, Now: time.Now,
	}
	a.Once(context.Background())

	if sc, _ := s.Get(context.Background(), older); sc.Status != StatusQueued {
		t.Fatalf("a scan on a failing endpoint started: %s", sc.Status)
	}
	if sc, _ := s.Get(context.Background(), newer); sc.Status != StatusRunning {
		t.Fatalf("a scan on a healthy endpoint did not start: %s", sc.Status)
	}
	if st, _, _ := endpointStatus(t, s, failing); st != "failing" {
		t.Fatalf("the failing endpoint's status is %s", st)
	}
}

func TestEndpointForBuildsTheScansFrozenEndpoint(t *testing.T) {
	id := uuid.New()
	sc := &Scan{Endpoint: map[string]any{
		"id": id.String(), "name": "Lab", "kind": "ollama", "model": "qwen4-35b-a3b-scan:128k",
		"baseUrl": "http://ollama.lan:11434", "contextLength": float64(131072), "maxConcurrentScans": float64(1),
	}}
	ep, err := EndpointFor(loopbackPolicy(), nil)(sc)
	if err != nil {
		t.Fatal(err)
	}
	o, ok := ep.(*model.Ollama)
	if !ok || o.BaseURL != "http://ollama.lan:11434" || o.Model != "qwen4-35b-a3b-scan:128k" || o.ContextLength != 131072 {
		t.Fatalf("got %#v", ep)
	}
	settings := ep.Settings()
	if settings["id"] != id.String() || settings["name"] != "Lab" || settings["sampling"] != "modelfile" {
		t.Fatalf("settings %v", settings)
	}
	if _, err := EndpointFor(loopbackPolicy(), nil)(&Scan{}); err == nil {
		t.Fatal("a scan with no endpoint must not run")
	}
}
