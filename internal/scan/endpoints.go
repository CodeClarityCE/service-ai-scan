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
}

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

// OllamaCheck runs the Ollama preflight through the private-host guard.
func OllamaCheck(p netguard.Policy) func(ctx context.Context, e EndpointRow) error {
	return func(ctx context.Context, e EndpointRow) error {
		if e.Kind != "ollama" {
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
	log := p.Log.WithField("endpoint_id", e.ID)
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

// ErrNoEndpoint is the failure of a scan that has no endpoint settings to run with.
var ErrNoEndpoint = errUser{"The scan has no model endpoint: start it again on an endpoint."}

// EndpointFor builds the endpoint a scan runs on from the settings it froze at start.
func EndpointFor(p netguard.Policy) func(sc *Scan) (model.Endpoint, error) {
	return func(sc *Scan) (model.Endpoint, error) {
		f := sc.Endpoint
		kind, _ := f["kind"].(string)
		if f == nil || kind == "" {
			return nil, ErrNoEndpoint
		}
		if kind != "ollama" {
			return nil, errors.New("endpoint kind " + kind + " is not supported")
		}
		base, _ := f["baseUrl"].(string)
		tag, _ := f["model"].(string)
		ctxLen := model.MinContextLength
		if n, ok := f["contextLength"].(float64); ok && int(n) > ctxLen {
			ctxLen = int(n)
		}
		pinned := map[string]any{}
		for _, k := range []string{"id", "name", "maxConcurrentScans"} {
			if v, ok := f[k]; ok {
				pinned[k] = v
			}
		}
		return &model.Ollama{BaseURL: base, Model: tag, ContextLength: ctxLen, Pinned: pinned, Client: chatClient(base, p)}, nil
	}
}

// chatClient is the guarded client for model turns, which may run for an hour.
func chatClient(base string, p netguard.Policy) *http.Client {
	p.Timeout = 60 * time.Minute
	return netguard.Client(base, p)
}
