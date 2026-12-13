package netguard

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, c *http.Client, u string) error {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
	resp, err := c.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	return err
}

func TestRefusesAHostnameThatResolvesToLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	u := "http://localhost:" + port
	c := Client(u, Policy{Timeout: time.Second})
	err := get(t, c, u)
	if err == nil || !strings.Contains(err.Error(), "AI_SCAN_ALLOWED_PRIVATE_HOSTS") {
		t.Fatalf("got %v, want a refusal naming the allowlist", err)
	}
}

func TestRefusesPrivateAndMetadataAddresses(t *testing.T) {
	for _, u := range []string{"http://10.1.2.3:11434", "http://169.254.169.254", "http://[::1]:11434", "http://192.168.1.10"} {
		err := get(t, Client(u, Policy{Timeout: time.Second}), u)
		if err == nil || !strings.Contains(err.Error(), "AI_SCAN_ALLOWED_PRIVATE_HOSTS") {
			t.Fatalf("%s: got %v", u, err)
		}
	}
}

func TestAllowsAListedHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	u := "http://localhost:" + port
	c := Client(u, Policy{Timeout: time.Second, AllowedPrivateHosts: ParseHosts(" other.lan , LOCALHOST ")})
	if err := get(t, c, u); err != nil {
		t.Fatal(err)
	}
}

func TestDoesNotFollowRedirectsToAnotherHost(t *testing.T) {
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer inner.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL, http.StatusFound)
	}))
	defer srv.Close()
	host, _ := url.Parse(srv.URL)
	c := Client(srv.URL, Policy{Timeout: time.Second, AllowedPrivateHosts: []string{host.Hostname()}})
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("followed the redirect: %d", resp.StatusCode)
	}
}
