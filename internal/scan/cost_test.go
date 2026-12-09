package scan

import (
	"context"
	"math"
	"time"

	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/record"
	"github.com/sirupsen/logrus"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/CodeClarityCE/service-ai-scan/internal/secretkey"
	"github.com/google/uuid"
)

// testSecretsKey is a made-up 32-byte key for sealing endpoint keys in tests.
var testSecretsKey = []byte(strings.Repeat("k", 32))

// seal encrypts like the API's SecretsCipher.
func seal(t *testing.T, plaintext, context string) secretkey.Sealed {
	t.Helper()
	block, _ := aes.NewCipher(testSecretsKey)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	body := gcm.Seal(nil, nonce, []byte(plaintext), []byte(context))
	return secretkey.Sealed{KeyID: secretkey.KeyID(testSecretsKey), Nonce: base64.StdEncoding.EncodeToString(nonce), Ciphertext: base64.StdEncoding.EncodeToString(body)}
}

// costStub is an Anthropic messages endpoint whose every turn lists the root and costs $1
// at the test price table (50,000 output tokens at $20 per million).
type costStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
	keys   []string
	onTurn func(n int)
}

func newCostStub(t *testing.T) *costStub {
	t.Helper()
	s := &costStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		key := r.Header.Get("x-api-key")
		if key == "" {
			key = strings.TrimPrefix(r.Header.Get("authorization"), "Bearer ")
		}
		s.mu.Lock()
		s.keys = append(s.keys, key)
		n := len(s.keys)
		s.mu.Unlock()
		if s.onTurn != nil {
			s.onTurn(n)
		}
		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg","type":"message","role":"assistant","model":"claude-opus-5-5",
			"content":[{"type":"tool_use","id":"c`+string(rune('a'+n%26))+`","name":"list_directory","input":{"path":"."}}],
			"stop_reason":"tool_use","stop_details":null,"usage":{"input_tokens":0,"output_tokens":50000}}`)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *costStub) turns() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// hostedHarness runs the DB harness's scan on an Anthropic endpoint row with the given cap.
func hostedHarness(t *testing.T, capUSD float64) (*dbHarness, *costStub, uuid.UUID) {
	t.Helper()
	d := newDBHarness(t, listForever)
	stub := newCostStub(t)
	endpoint := uuid.New()
	k := seal(t, "sk-ant-first-key", "ai_scan_endpoint.key:"+endpoint.String())
	d.exec(t, `INSERT INTO ai_scan_endpoint (id, name, kind, model, base_url, max_concurrent_scans, created_on, "organizationId", key_ciphertext, key_nonce, key_id)
		VALUES (?, 'Hosted', 'anthropic', 'claude-opus-5-5', ?, 4, now(), ?, ?, ?, ?)`, endpoint, stub.srv.URL, uuid.New(), k.Ciphertext, k.Nonce, k.KeyID)
	consent := uuid.New()
	d.exec(t, `INSERT INTO ai_scan_endpoint_consent (id, given_on, provider, model, base_url, text_version, text_hash, "endpointId")
		VALUES (?, now(), 'anthropic', 'claude-opus-5-5', ?, ?, 'h', ?)`, consent, stub.srv.URL, ConsentTextVersion, endpoint)
	frozen, _ := json.Marshal(map[string]any{
		"id": endpoint, "name": "Hosted", "kind": "anthropic", "model": "claude-opus-5-5", "baseUrl": stub.srv.URL,
		"maxConcurrentScans": 4, "maxCostPerScanUsd": capUSD, "consentId": consent,
		"priceTable": map[string]float64{"input": 4, "output": 20, "cache_write": 8, "cache_read": 0.2},
	})
	d.exec(t, `UPDATE ai_scan SET endpoint = ?, "endpointId" = ? WHERE id = ?`, string(frozen), endpoint, d.scan)
	d.runner.Endpoint = nil
	d.runner.EndpointFor = EndpointFor(loopbackPolicy(), d.db.EndpointKey(testSecretsKey))
	return d, stub, endpoint
}

func TestHostedScanStopsAtItsCostCapAndUsesAReplacedKeyAtTheNextRequest(t *testing.T) {
	d, stub, endpoint := hostedHarness(t, 3.5)
	stub.onTurn = func(n int) {
		if n == 2 {
			k := seal(t, "sk-ant-second-key", "ai_scan_endpoint.key:"+endpoint.String())
			d.exec(t, `UPDATE ai_scan_endpoint SET key_ciphertext = ?, key_nonce = ? WHERE id = ?`, k.Ciphertext, k.Nonce, endpoint)
		}
	}
	d.admit(t)
	d.run(t)

	keys := stub.turns()
	// $1 a turn: the fourth turn passes the $3.50 cap and ends the probe.
	if len(keys) != 4 {
		t.Fatalf("ran %d model turns, want 4", len(keys))
	}
	if keys[0] != "sk-ant-first-key" || keys[1] != "sk-ant-first-key" || keys[2] != "sk-ant-second-key" {
		t.Fatalf("keys per turn %v", keys)
	}
	sc := d.get(t)
	if sc.Status != StatusStopped || sc.StopReason == nil || *sc.StopReason != "Cost cap reached ($3.50)." {
		t.Fatalf("scan %s, reason %v", sc.Status, sc.StopReason)
	}
	if sc.CostUSD != 4 {
		t.Fatalf("cost %v, want 4", sc.CostUSD)
	}
	if sc.Progress == nil || sc.Progress.CostUSD == nil || *sc.Progress.CostUSD != 4 || sc.Progress.CostCapUSD == nil || *sc.Progress.CostCapUSD != 3.5 {
		t.Fatalf("progress %+v", sc.Progress)
	}
	// Each stub turn reports 50,000 output tokens.
	if sc.Progress.OutputTokens != 200000 || sc.Progress.InputTokens != 0 {
		t.Fatalf("tokens %d in, %d out", sc.Progress.InputTokens, sc.Progress.OutputTokens)
	}
	logs := d.logs.String()
	if strings.Contains(logs, "sk-ant-") {
		t.Fatal("a key reached the logs")
	}
}

func TestHostedScanStartsNoProbeUnderTheTenPercentReserve(t *testing.T) {
	d, stub, _ := hostedHarness(t, 10)
	d.admit(t)
	d.step(t) // snapshot
	// $9.05 spent leaves $0.95, under the $1 reserve.
	d.exec(t, `UPDATE ai_scan SET cost_usd = 9.05 WHERE id = ?`, d.scan)
	d.run(t)

	if n := len(stub.turns()); n != 0 {
		t.Fatalf("ran %d model turns under the reserve", n)
	}
	sc := d.get(t)
	if sc.Status != StatusStopped || sc.StopReason == nil || *sc.StopReason != "Cost cap reached ($10.00)." {
		t.Fatalf("scan %s, reason %v", sc.Status, sc.StopReason)
	}
	if got := strings.Join(d.events(t), " "); strings.Contains(got, "probe.started") {
		t.Fatalf("a probe started: %s", got)
	}
}

func TestHostedScanStartsAProbeWithTheReserveLeft(t *testing.T) {
	d, stub, _ := hostedHarness(t, 10)
	d.admit(t)
	d.step(t) // snapshot
	// $8.95 spent leaves $1.05: recon starts, and its second turn reaches the cap.
	d.exec(t, `UPDATE ai_scan SET cost_usd = 8.95 WHERE id = ?`, d.scan)
	d.run(t)
	if n := len(stub.turns()); n != 2 {
		t.Fatalf("ran %d model turns, want 2", n)
	}
	if sc := d.get(t); sc.Status != StatusStopped || *sc.StopReason != "Cost cap reached ($10.00)." {
		t.Fatalf("scan %s, reason %v", sc.Status, sc.StopReason)
	}
}

func TestPriceTableChargesCachedTokensAtTheirOwnPrices(t *testing.T) {
	p := PriceTable{Input: 4, Output: 20, CacheWrite: 8, CacheRead: 0.2}
	// 100k uncached, 300k written, 600k read, 10k out: $0.40 + $2.40 + $0.12 + $0.20.
	got := p.Cost(model.Usage{InputTokens: 1_000_000, CacheWriteTokens: 300_000, CacheReadTokens: 600_000, OutputTokens: 10_000})
	if math.Abs(got-3.12) > 1e-9 {
		t.Fatalf("cost %v, want 3.12", got)
	}
}

func TestPreflightLooksTheHostedModelUpWithTheStoredKey(t *testing.T) {
	s := testStore(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		if r.Header.Get("x-api-key") != "sk-ant-good" && r.Header.Get("authorization") != "Bearer sk-ant-good" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"type":"model","id":"claude-opus-5-5","display_name":"Claude Opus 5.5","created_at":"2026-10-01T00:00:00Z"}`)
	}))
	t.Cleanup(srv.Close)
	add := func(key string) uuid.UUID {
		id := uuid.New()
		k := seal(t, key, EndpointKeyContext(id))
		if _, err := s.DB.Exec(`INSERT INTO ai_scan_endpoint (id, name, kind, model, base_url, created_on, "organizationId", key_ciphertext, key_nonce, key_id)
			VALUES (?, 'Hosted', 'anthropic', 'claude-opus-5-5', ?, now(), ?, ?, ?, ?)`, id, srv.URL, uuid.New(), k.Ciphertext, k.Nonce, k.KeyID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	good, bad := add("sk-ant-good"), add("sk-ant-revoked")
	p := &Preflight{Store: s, Check: EndpointCheck(loopbackPolicy(), s.EndpointKey(testSecretsKey)), Log: logrus.New(), Now: time.Now, RecheckAfter: time.Minute}
	p.CheckAll(context.Background())
	if status, msg, checked := endpointStatus(t, s, good); status != EndpointOK || msg != "" || !checked {
		t.Fatalf("good key: %s %q", status, msg)
	}
	if status, msg, _ := endpointStatus(t, s, bad); status != EndpointFailing || msg != "Anthropic refused the API key" {
		t.Fatalf("bad key: %s %q", status, msg)
	}
}

func TestHostedScanWithoutAPinnedConsentFailsBeforeSendingAnything(t *testing.T) {
	d, stub, _ := hostedHarness(t, 10)
	// Admission would hold such a scan; this checks the runner's own guard behind it.
	d.exec(t, `UPDATE ai_scan SET endpoint = endpoint - 'consentId', status = 'running', step_seq = 1,
		next_step = '{"kind":"snapshot"}', started_on = now(), heartbeat_at = now() WHERE id = ?`, d.scan)
	if err := d.runner.Publish(Message{ScanID: d.scan, Seq: 1}); err != nil {
		t.Fatal(err)
	}
	d.run(t)
	sc := d.get(t)
	if sc.Status != StatusFailed || sc.FailureReason == nil || !strings.Contains(*sc.FailureReason, "consent") || len(stub.turns()) != 0 {
		t.Fatalf("scan %s, reason %v, turns %d", sc.Status, sc.FailureReason, len(stub.turns()))
	}
}

func TestHostedScanPinsItsConsentInTheRecordHeader(t *testing.T) {
	d, _, _ := hostedHarness(t, 3.5)
	d.admit(t)
	d.run(t)
	sc := d.get(t)
	want, _ := sc.Endpoint["consentId"].(string)
	rec, err := record.Read(filepath.Join(ScanDir(d.runner.RecordsDir, sc.OrganizationID, d.scan), "record"))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _ := rec.Header["endpoint"].(map[string]any)
	if want == "" || endpoint["consentId"] != want {
		t.Fatalf("header endpoint %v, want consentId %q", endpoint, want)
	}
}
