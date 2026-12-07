package tools

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sourceTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "src", "routes"), 0o700))
	must(os.WriteFile(filepath.Join(root, "src", "app.ts"), []byte("line one\nline two\nline three\n"), 0o600))
	must(os.WriteFile(filepath.Join(root, "src", "routes", "user.ts"), []byte("export {}\n"), 0o600))
	outside := t.TempDir()
	must(os.WriteFile(filepath.Join(outside, "secret"), []byte("nope"), 0o600))
	must(os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "escape")))
	return root
}

func call(t *testing.T, s *Server, tool string, in map[string]any) Response {
	t.Helper()
	raw, _ := json.Marshal(in)
	return s.Call(context.Background(), Request{Tool: tool, Input: raw, MaxBytes: 1024})
}

func TestReadFileNumbersLines(t *testing.T) {
	s := &Server{Root: sourceTree(t)}
	r := call(t, s, ReadFile, map[string]any{"path": "src/app.ts", "startLine": 2, "endLine": 3})
	if r.Outcome != OutcomeOK || !strings.HasPrefix(r.Content, "src/app.ts (lines 2-3 of 4)\n    2| line two\n    3| line three") {
		t.Fatalf("got %+v", r)
	}
}

func TestPathsStayInsideSource(t *testing.T) {
	s := &Server{Root: sourceTree(t)}
	for _, p := range []string{"../x", "/etc/passwd", "escape", "src/../../x", "a\x00b"} {
		if r := call(t, s, ReadFile, map[string]any{"path": p}); r.Outcome != OutcomeRefused {
			t.Errorf("%q: got %+v", p, r)
		}
	}
}

func TestListDirectoryMarksKinds(t *testing.T) {
	s := &Server{Root: sourceTree(t)}
	r := call(t, s, ListDirectory, map[string]any{"path": "."})
	if r.Content != ".\nescape@\nsrc/" {
		t.Fatalf("got %q", r.Content)
	}
}

func TestResultsAreCapped(t *testing.T) {
	content, truncated, reason := Cap(strings.Repeat("é", 600), 1001)
	if !truncated || !strings.HasSuffix(content, "[truncated at 1001 bytes]") || !strings.Contains(reason, "1200") {
		t.Fatalf("got %q %v %q", content[len(content)-40:], truncated, reason)
	}
}

func TestUnknownToolIsRefused(t *testing.T) {
	s := &Server{Root: sourceTree(t)}
	if r := call(t, s, "write_file", map[string]any{"path": "x"}); r.Outcome != OutcomeRefused {
		t.Fatalf("got %+v", r)
	}
}

// A ripgrep that prints a path outside the source is a containment failure.
func TestSearchOutsideSourceIsContainmentFailure(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "rg")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '/etc/passwd\\0001:root\\n'\n"), 0o700); err != nil { //nolint:gosec // the fake ripgrep must be executable
		t.Fatal(err)
	}
	s := &Server{Root: sourceTree(t), Ripgrep: fake}
	if r := call(t, s, SearchCode, map[string]any{"pattern": "root"}); r.Outcome != OutcomeContainmentFailure {
		t.Fatalf("got %+v", r)
	}
}

func TestSearchRefusesFlagPatterns(t *testing.T) {
	s := &Server{Root: sourceTree(t), Ripgrep: "/bin/false"}
	if r := call(t, s, SearchCode, map[string]any{"pattern": "--pre=sh"}); r.Outcome != OutcomeRefused {
		t.Fatalf("got %+v", r)
	}
}

func TestClientTalksToServerOverSocket(t *testing.T) {
	s := &Server{Root: sourceTree(t)}
	sock := filepath.Join(t.TempDir(), "tools.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() { _ = s.Serve(context.Background(), l) }()
	c := &Client{Socket: sock, MaxBytes: 1024}
	r := c.Call(context.Background(), ListDirectory, json.RawMessage(`{"path":"src"}`))
	if r.Outcome != OutcomeOK || r.Content != "src\napp.ts\nroutes/" {
		t.Fatalf("got %+v", r)
	}
	if r := c.Call(context.Background(), ReadFile, json.RawMessage(`{"path":"../x"}`)); r.Outcome != OutcomeRefused {
		t.Fatalf("worker must refuse before sending: %+v", r)
	}
}

func TestClientReportsMissingServer(t *testing.T) {
	c := &Client{Socket: filepath.Join(t.TempDir(), "none.sock"), MaxBytes: 1024}
	if r := c.Call(context.Background(), ListDirectory, json.RawMessage(`{"path":"."}`)); !IsUnavailable(r) {
		t.Fatalf("got %+v", r)
	}
}

func TestCwesOf(t *testing.T) {
	got := cwesOf(map[string]any{"cwe": []any{"CWE-89: SQL", "CWE-89: again", "CWE-79"}})
	if strings.Join(got, ",") != "CWE-89,CWE-79" {
		t.Fatalf("got %v", got)
	}
}

func TestParseEdgeScanSplitsListenersFromRegistrations(t *testing.T) {
	got := ParseEdgeScan("src/server.ts:15 codeclarity-edge-listener-http\nsrc/routes/a.ts:7 codeclarity-edge-registration-route\nno results")
	if len(got) != 2 || !got[0].Listener || got[0].File != "src/server.ts" || got[0].Line != 15 || got[1].Listener {
		t.Fatalf("got %+v", got)
	}
}

func TestEdgeScanIsRefusedWithoutItsRules(t *testing.T) {
	srv := &Server{Root: t.TempDir()}
	if r := srv.Call(context.Background(), Request{Tool: EdgeScan, Input: []byte(`{"path":"."}`)}); r.Outcome != OutcomeRefused {
		t.Fatalf("got %+v", r)
	}
}
