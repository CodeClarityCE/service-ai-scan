package scan

import (
	"context"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// capacity counts running scans per endpoint capacity group and says when a group is full.
// Ollama groups by normalized base URL across organizations; other kinds by endpoint row.
type capacity struct {
	limit   map[string]int
	running map[string]int
	// rows maps an endpoint row to its group, for queued scans with no frozen settings.
	rows map[uuid.UUID]string
}

// capacityKey names the group an endpoint's scans share.
func capacityKey(kind, baseURL, id string) string {
	if kind == KindOllama {
		return "ollama " + normalizeBaseURL(baseURL)
	}
	return "row " + id
}

// normalizeBaseURL lowercases scheme and host and drops user info, default ports and trailing slashes.
func normalizeBaseURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return raw
	}
	scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname())
	defaultPort := map[string]string{"http": "80", "https": "443"}[scheme]
	if p := u.Port(); p != "" && p != defaultPort {
		host += ":" + p
	}
	return scheme + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}

// frozenKey is the group of a scan from its frozen endpoint settings, or "" when it has none.
func frozenKey(f map[string]any) string {
	kind, _ := f["kind"].(string)
	if kind == "" {
		return ""
	}
	base, _ := f["baseUrl"].(string)
	id, _ := f["id"].(string)
	return capacityKey(kind, base, id)
}

// loadCapacity reads endpoint limits and running scans inside the admission transaction.
func loadCapacity(ctx context.Context, tx bun.Tx) (*capacity, error) {
	c := &capacity{limit: map[string]int{}, running: map[string]int{}, rows: map[uuid.UUID]string{}}
	var rows []struct {
		ID      uuid.UUID `bun:"id"`
		Kind    string    `bun:"kind"`
		BaseURL string    `bun:"base_url"`
		Max     int       `bun:"max_concurrent_scans"`
		Removed bool      `bun:"removed"`
	}
	if err := tx.NewRaw(`SELECT id, kind, base_url, max_concurrent_scans, removed FROM ai_scan_endpoint`).Scan(ctx, &rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		key := capacityKey(r.Kind, r.BaseURL, r.ID.String())
		c.rows[r.ID] = key
		if r.Removed {
			continue
		}
		if l, ok := c.limit[key]; !ok || r.Max < l {
			c.limit[key] = r.Max
		}
	}
	var running []Scan
	if err := tx.NewSelect().Model(&running).Column("endpoint", "endpointId").
		Where("status = ?", StatusRunning).Scan(ctx); err != nil {
		return nil, err
	}
	for i := range running {
		if key := c.key(&running[i]); key != "" {
			c.running[key]++
		}
	}
	return c, nil
}

// key is the group a scan counts against, or "" for a scan with no endpoint (the fake endpoint).
func (c *capacity) key(sc *Scan) string {
	if key := frozenKey(sc.Endpoint); key != "" {
		return key
	}
	if sc.EndpointID != nil {
		return c.rows[*sc.EndpointID]
	}
	return ""
}

// take reserves room for the scan, reporting false when its group is full or has no endpoint left.
func (c *capacity) take(sc *Scan) bool {
	key := c.key(sc)
	if key == "" {
		return sc.EndpointID == nil
	}
	limit, ok := c.limit[key]
	if !ok {
		limit = frozenLimit(sc.Endpoint)
	}
	if c.running[key] >= limit {
		return false
	}
	c.running[key]++
	return true
}

// frozenLimit is the capacity a scan froze, for a group whose endpoint rows all changed or went.
func frozenLimit(f map[string]any) int {
	if n, ok := f["maxConcurrentScans"].(float64); ok && n >= 1 {
		return int(n)
	}
	return 1
}
