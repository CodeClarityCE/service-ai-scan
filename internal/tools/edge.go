package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EdgeFile is a file a pinned edge rule matched: a network listener or a route registration.
type EdgeFile struct {
	File     string
	Line     int
	Rule     string
	Listener bool
}

// edgeScan runs Semgrep with only the edge rules and prints "path:line rule" per match.
func (s *Server) edgeScan(ctx context.Context, in input) (string, error) {
	if s.EdgeRules == "" {
		return "", refuse("edge rules are not installed")
	}
	path := in.Path
	if path == "" {
		path = "."
	}
	real, err := confine(s.root, path)
	if err != nil {
		return "", err
	}
	argv := append([]string{s.Semgrep}, semgrepFlags...)
	argv = append(argv, "--config="+s.EdgeRules, "--", argPath(s.root, real))
	env := []string{"HOME=/tmp", "PATH=/usr/bin:/bin", "LD_LIBRARY_PATH=" + filepath.Join(filepath.Dir(s.Semgrep), "libs")}
	res, err := run(ctx, argv, env, s.root, 64<<20, 600*time.Second)
	if err != nil {
		return "", refuse("semgrep could not start")
	}
	if res.timedOut || res.capped {
		return "", refuse("semgrep did not finish the edge scan")
	}
	var parsed semgrepOutput
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
		return "", refuse("semgrep failed: %s", lastChars(res.stderr, 500))
	}
	var lines []string
	for _, r := range parsed.Results {
		p, err := fromTool("semgrep", s.root, r.Path)
		if err != nil {
			return "", err
		}
		lines = append(lines, fmt.Sprintf("%s:%d %s", p, r.Start.Line, r.CheckID))
	}
	if len(lines) == 0 {
		return "no results", nil
	}
	return strings.Join(lines, "\n"), nil
}

// ParseEdgeScan reads edge_scan output; rules whose id contains "listener" mark listeners.
func ParseEdgeScan(out string) []EdgeFile {
	var files []EdgeFile
	for _, line := range strings.Split(out, "\n") {
		loc, rule, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		i := strings.LastIndexByte(loc, ':')
		if i < 0 {
			continue
		}
		n, err := strconv.Atoi(loc[i+1:])
		if err != nil {
			continue
		}
		files = append(files, EdgeFile{File: loc[:i], Line: n, Rule: rule, Listener: strings.Contains(rule, "listener")})
	}
	return files
}
