package tools

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

// Server answers tool calls over the source at Root. One call runs at a time.
type Server struct {
	Root    string // folder holding the unpacked source, mounted read-only
	Ripgrep string
	Semgrep string
	Rules   string
	// EdgeRules holds the pinned listener and registration rules.
	EdgeRules string

	root      string
	mu        sync.Mutex
	taintOnce sync.Once
	taint     map[string]bool
}

type input struct {
	Path      string `json:"path"`
	StartLine *int   `json:"startLine"`
	EndLine   *int   `json:"endLine"`
	Pattern   string `json:"pattern"`
}

const maxRequestBytes = 1 << 20

// Serve accepts connections until the listener closes; each connection carries one call.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.serveConn(ctx, conn)
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Minute))
	var req Request
	if err := json.NewDecoder(io.LimitReader(conn, maxRequestBytes)).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{Outcome: OutcomeRefused, Reason: "request is not valid JSON"})
		return
	}
	_ = json.NewEncoder(conn).Encode(s.Call(ctx, req))
}

// Call runs one tool and caps its result.
func (s *Server) Call(ctx context.Context, req Request) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := filepath.EvalSymlinks(s.Root)
	if err != nil {
		return Response{Outcome: OutcomeRefused, Reason: "no source is loaded"}
	}
	s.root = root
	var in input
	if len(req.Input) == 0 || json.Unmarshal(req.Input, &in) != nil {
		return Response{Outcome: OutcomeRefused, Reason: "input must be an object"}
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 || maxBytes > 1<<20 {
		maxBytes = 64 << 10
	}
	var out string
	switch req.Tool {
	case ReadFile:
		out, err = readFile(root, in)
	case ListDirectory:
		out, err = listDirectory(root, in)
	case SearchCode:
		out, err = s.searchCode(ctx, in, maxBytes)
	case SemgrepScan:
		out, err = s.semgrepScan(ctx, in, maxBytes)
	case EdgeScan:
		out, err = s.edgeScan(ctx, in)
	default:
		return Response{Outcome: OutcomeRefused, Reason: "unknown tool " + req.Tool}
	}
	return finish(out, err, maxBytes)
}

func finish(out string, err error, maxBytes int) Response {
	var r refusal
	var c containment
	switch {
	case errors.As(err, &c):
		return Response{Outcome: OutcomeContainmentFailure, Reason: c.msg}
	case errors.As(err, &r):
		return Response{Outcome: OutcomeRefused, Reason: r.msg}
	case err != nil:
		return Response{Outcome: OutcomeRefused, Reason: "tool failed"}
	}
	content, truncated, reason := Cap(out, maxBytes)
	return Response{Outcome: OutcomeOK, Content: content, Truncated: truncated, Reason: reason}
}

// Cap cuts text to maxBytes on a rune boundary and says why.
func Cap(text string, maxBytes int) (string, bool, string) {
	if len(text) <= maxBytes {
		return text, false, ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "\n[truncated at " + itoa(maxBytes) + " bytes]", true,
		"result capped at " + itoa(maxBytes) + " bytes (it had at least " + itoa(len(text)) + ")"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
