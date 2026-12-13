package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/CodeClarityCE/service-ai-scan/internal/model"
	"github.com/CodeClarityCE/service-ai-scan/internal/netguard"
	"github.com/CodeClarityCE/service-ai-scan/internal/secretkey"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/uptrace/bun"
)

// Endpoint statuses, as the API shows them.
const (
	EndpointUnchecked = "unchecked"
	EndpointOK        = "ok"
	EndpointFailing   = "failing"
)

// EndpointRow is a row of ai_scan_endpoint: an organization's model endpoint.
type EndpointRow struct {
	bun.BaseModel `bun:"table:ai_scan_endpoint,alias:e"`

	ID            uuid.UUID `bun:"id,pk,type:uuid"`
	Kind          string    `bun:"kind"`
	Model         string    `bun:"model"`
	BaseURL       string    `bun:"base_url"`
	ContextLength *int      `bun:"context_length"`
	// OrganizationID is the endpoint's organization, for log context.
	OrganizationID uuid.UUID `bun:"organizationId,type:uuid"`
}

// endpointKeyRow holds an endpoint's sealed API key, read only to send a request.
type endpointKeyRow struct {
	bun.BaseModel `bun:"table:ai_scan_endpoint,alias:e"`

	ID         uuid.UUID `bun:"id,pk,type:uuid"`
	Ciphertext *string   `bun:"key_ciphertext"`
	Nonce      *string   `bun:"key_nonce"`
	KeyID      *string   `bun:"key_id"`
}

// ErrNoKey is the failure of a hosted endpoint whose key cannot be read or decrypted.
var ErrNoKey = errors.New("the endpoint's API key cannot be read")

// EndpointKey reads and decrypts an endpoint's API key on every call, so a replaced key is used at once.
func (s *DBStore) EndpointKey(secrets []byte) func(ctx context.Context, id uuid.UUID) (string, error) {
	return func(ctx context.Context, id uuid.UUID) (string, error) {
		if secrets == nil {
			return "", ErrNoKey
		}
		row := &endpointKeyRow{}
		if err := s.DB.NewSelect().Model(row).Where("id = ?", id).Scan(ctx); err != nil {
			return "", ErrNoKey
		}
		if row.Ciphertext == nil || row.Nonce == nil || row.KeyID == nil {
			return "", ErrNoKey
		}
		key, err := secretkey.Decrypt(secrets, secretkey.Sealed{KeyID: *row.KeyID, Nonce: *row.Nonce, Ciphertext: *row.Ciphertext}, EndpointKeyContext(id))
		if err != nil {
			return "", ErrNoKey
		}
		return key, nil
	}
}

// EndpointKeyContext binds a sealed key to its endpoint row, as the API seals it.
func EndpointKeyContext(id uuid.UUID) string { return "ai_scan_endpoint.key:" + id.String() }

// EndpointStore reads endpoint rows and stores their preflight results.
type EndpointStore interface {
	// ActiveEndpoints lists the endpoints not removed.
	ActiveEndpoints(ctx context.Context) ([]EndpointRow, error)
	// QueuedEndpoints lists the endpoints, not removed, that queued scans wait for.
	QueuedEndpoints(ctx context.Context) ([]EndpointRow, error)
	SetEndpointStatus(ctx context.Context, id uuid.UUID, checkErr error, at time.Time) error
}

func (s *DBStore) ActiveEndpoints(ctx context.Context) ([]EndpointRow, error) {
	var rows []EndpointRow
	err := s.DB.NewSelect().Model(&rows).Where("removed = false").Order("created_on").Scan(ctx)
	return rows, err
}

func (s *DBStore) QueuedEndpoints(ctx context.Context) ([]EndpointRow, error) {
	var rows []EndpointRow
	err := s.DB.NewSelect().Model(&rows).
		Where(`removed = false AND id IN (SELECT "endpointId" FROM ai_scan WHERE status = ?)`, StatusQueued).
		Scan(ctx)
	return rows, err
}

func (s *DBStore) SetEndpointStatus(ctx context.Context, id uuid.UUID, checkErr error, at time.Time) error {
	status, msg := EndpointOK, (*string)(nil)
	if checkErr != nil {
		status = EndpointFailing
		m := checkErr.Error()
		if len(m) > 500 {
			m = m[:500]
		}
		msg = &m
	}
	_, err := s.DB.NewUpdate().Model((*EndpointRow)(nil)).
		Set("status = ?", status).Set("status_error = ?", msg).Set("checked_at = ?", at).
		Where("id = ?", id).Exec(ctx)
	return err
}

// EndpointCheck runs the preflight of each endpoint kind through the private-host guard; key reads
// a hosted endpoint's API key.
func EndpointCheck(p netguard.Policy, key func(ctx context.Context, id uuid.UUID) (string, error)) func(ctx context.Context, e EndpointRow) error {
	ollama := OllamaCheck(p)
	return func(ctx context.Context, e EndpointRow) error {
		if e.Kind != KindAnthropic {
			return ollama(ctx, e)
		}
		a := &model.Anthropic{BaseURL: e.BaseURL, Model: e.Model, Client: netguard.Client(e.BaseURL, p),
			Key: func(ctx context.Context) (string, error) { return key(ctx, e.ID) }}
		return a.Check(ctx)
	}
}

// Endpoint kinds.
const (
	KindOllama    = "ollama"
	KindAnthropic = "anthropic"
)

// OllamaCheck runs the Ollama preflight through the private-host guard.
func OllamaCheck(p netguard.Policy) func(ctx context.Context, e EndpointRow) error {
	return func(ctx context.Context, e EndpointRow) error {
		if e.Kind != KindOllama {
			return fmt.Errorf("endpoint kind %s is not supported", e.Kind)
		}
		ctxLen := model.MinContextLength
		if e.ContextLength != nil && *e.ContextLength > ctxLen {
			ctxLen = *e.ContextLength
		}
		o := &model.Ollama{BaseURL: e.BaseURL, Model: e.Model, ContextLength: ctxLen, Client: netguard.Client(e.BaseURL, p)}
		return o.Check(ctx)
	}
}

// Preflight checks endpoints and stores each result as the row's status.
type Preflight struct {
	Store EndpointStore
	Check func(ctx context.Context, e EndpointRow) error
	Log   logrus.FieldLogger
	Now   func() time.Time
	// RecheckAfter is how long a result stands before a scan's admission checks again.
	RecheckAfter time.Duration

	mu   sync.Mutex
	last map[uuid.UUID]result
}

type result struct {
	at time.Time
	ok bool
}

func (p *Preflight) check(ctx context.Context, e EndpointRow) bool {
	err := p.Check(ctx, e)
	now := p.Now()
	log := p.Log.WithFields(logrus.Fields{"endpoint_id": e.ID, "organization_id": e.OrganizationID})
	if serr := p.Store.SetEndpointStatus(ctx, e.ID, err, now); serr != nil {
		log.WithError(serr).Warn("could not store the endpoint check")
	}
	p.mu.Lock()
	if p.last == nil {
		p.last = map[uuid.UUID]result{}
	}
	prev, seen := p.last[e.ID]
	p.last[e.ID] = result{at: now, ok: err == nil}
	p.mu.Unlock()
	if err != nil && (!seen || prev.ok) {
		log.WithField("error", err.Error()).Warn("model endpoint check failed; its scans wait until it passes")
	} else if err == nil && seen && !prev.ok {
		log.Info("model endpoint check passed")
	}
	return err == nil
}

// Ready reports whether scans may start on the endpoint, checking it again once the last result is old.
func (p *Preflight) Ready(ctx context.Context, e EndpointRow) bool {
	p.mu.Lock()
	r, seen := p.last[e.ID]
	p.mu.Unlock()
	if seen && p.Now().Sub(r.at) < p.RecheckAfter {
		return r.ok
	}
	return p.check(ctx, e)
}

// CheckAll checks every endpoint not removed.
func (p *Preflight) CheckAll(ctx context.Context) {
	rows, err := p.Store.ActiveEndpoints(ctx)
	if err != nil {
		p.Log.WithError(err).Warn("could not list model endpoints")
		return
	}
	for _, e := range rows {
		p.check(ctx, e)
	}
}

// Run checks every endpoint now and then on every tick until ctx ends.
func (p *Preflight) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.CheckAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ErrNoConsent is the failure of a hosted scan that pinned no consent at start.
var ErrNoConsent = errUser{"The hosted endpoint has no recorded consent: an ADMIN must give it, then start the scan again."}

// ErrNoEndpoint is the failure of a scan that has no endpoint settings to run with.
var ErrNoEndpoint = errUser{"The scan has no model endpoint: start it again on an endpoint."}

// EndpointFor builds the endpoint a scan runs on from the settings it froze at start. A hosted
// endpoint's key is never frozen: key reads it from the endpoint row at every request.
func EndpointFor(p netguard.Policy, key func(ctx context.Context, id uuid.UUID) (string, error)) func(sc *Scan) (model.Endpoint, error) {
	return func(sc *Scan) (model.Endpoint, error) {
		f := sc.Endpoint
		kind, _ := f["kind"].(string)
		if f == nil || kind == "" {
			return nil, ErrNoEndpoint
		}
		base, _ := f["baseUrl"].(string)
		tag, _ := f["model"].(string)
		pinned := map[string]any{}
		for _, k := range []string{"id", "name", "maxConcurrentScans", "priceTable", "maxCostPerScanUsd", "consentId"} {
			if v, ok := f[k]; ok {
				pinned[k] = v
			}
		}
		switch kind {
		case KindOllama:
			ctxLen := model.MinContextLength
			if n, ok := f["contextLength"].(float64); ok && int(n) > ctxLen {
				ctxLen = int(n)
			}
			return &model.Ollama{BaseURL: base, Model: tag, ContextLength: ctxLen, Pinned: pinned, Client: chatClient(base, p)}, nil
		case KindAnthropic:
			if sc.EndpointID == nil || costOf(sc) == nil {
				return nil, errUser{"The scan's hosted endpoint has no price table or cost cap: start it again."}
			}
			// Source goes to a hosted provider only under a consent the API pinned at start.
			if c, _ := f["consentId"].(string); c == "" {
				return nil, ErrNoConsent
			}
			id := *sc.EndpointID
			return &model.Anthropic{BaseURL: base, Model: tag, Pinned: pinned, Client: chatClient(base, p),
				Key: func(ctx context.Context) (string, error) { return key(ctx, id) }}, nil
		}
		return nil, errors.New("endpoint kind " + kind + " is not supported")
	}
}

// chatClient is the guarded client for model turns, which may run for an hour.
func chatClient(base string, p netguard.Policy) *http.Client {
	p.Timeout = 60 * time.Minute
	return netguard.Client(base, p)
}

// ConsentTextVersion mirrors the API's CONSENT_TEXT_VERSION (ai-scan-consent.ts); keep both in step.
const ConsentTextVersion = 1

// repinConsent checks that a new hosted scan may start under its endpoint's latest consent: same
// model and base URL, not withdrawn, current text. It pins that consent on the scan when it changed.
func repinConsent(ctx context.Context, tx bun.Tx, q *Scan) (bool, error) {
	if kind, _ := q.Endpoint["kind"].(string); kind != KindAnthropic {
		return true, nil
	}
	if q.EndpointID == nil {
		return false, nil
	}
	var latest []struct {
		ID          uuid.UUID  `bun:"id"`
		Model       string     `bun:"model"`
		BaseURL     string     `bun:"base_url"`
		TextVersion int        `bun:"text_version"`
		WithdrawnOn *time.Time `bun:"withdrawn_on"`
	}
	err := tx.NewRaw(`SELECT id, model, base_url, text_version, withdrawn_on FROM ai_scan_endpoint_consent
		WHERE "endpointId" = ? AND provider = ? ORDER BY given_on DESC LIMIT 1`, *q.EndpointID, KindAnthropic).Scan(ctx, &latest)
	if err != nil {
		return false, err
	}
	model, _ := q.Endpoint["model"].(string)
	base, _ := q.Endpoint["baseUrl"].(string)
	if len(latest) == 0 {
		return false, nil
	}
	c := latest[0]
	if c.WithdrawnOn != nil || c.TextVersion < ConsentTextVersion || c.Model != model || c.BaseURL != base {
		return false, nil
	}
	if pinned, _ := q.Endpoint["consentId"].(string); pinned != c.ID.String() {
		q.Endpoint["consentId"] = c.ID.String()
		if _, err := tx.NewUpdate().Model((*Scan)(nil)).Set("endpoint = ?", q.Endpoint).Where("id = ?", q.ID).Exec(ctx); err != nil {
			return false, err
		}
	}
	return true, nil
}
