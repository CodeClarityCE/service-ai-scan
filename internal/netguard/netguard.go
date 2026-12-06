// Package netguard builds HTTP clients for model endpoints that refuse private, loopback and
// link-local destinations unless the operator allows the endpoint's host.
package netguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Policy is the operator's allowlist and the client's overall timeout.
type Policy struct {
	// AllowedPrivateHosts are host names (lowercase) allowed on internal addresses.
	AllowedPrivateHosts []string
	Timeout             time.Duration
}

// ParseHosts reads the comma-separated AI_SCAN_ALLOWED_PRIVATE_HOSTS value.
func ParseHosts(v string) []string {
	var out []string
	for _, h := range strings.Split(v, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// Loopback, private, link-local (cloud metadata), shared and reserved ranges, as the API refuses them.
var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// Internal reports whether an address is one the guard refuses.
func Internal(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range reserved {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Allowed reports whether the URL's host is on the allowlist.
func (p Policy) Allowed(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range p.AllowedPrivateHosts {
		if h == host {
			return true
		}
	}
	return false
}

// Client returns an HTTP client for one endpoint. Unless its host is allowed, every connection
// checks the resolved address just before dialing. Proxies and redirects are never used.
func Client(baseURL string, p Policy) *http.Client {
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if !p.Allowed(baseURL) {
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("refused connection to %s: unreadable address", address)
			}
			if Internal(ap.Addr()) {
				return fmt.Errorf("refused connection to a private, loopback or link-local address; the operator must list the host in AI_SCAN_ALLOWED_PRIVATE_HOSTS")
			}
			return nil
		}
	}
	return &http.Client{
		Timeout: p.Timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: p.Timeout,
			MaxIdleConnsPerHost:   2,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
