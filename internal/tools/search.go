package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// ripgrepFlags are fixed: no config file, no repo ignore files, no symlink following.
var ripgrepFlags = []string{
	"--no-config", "--no-ignore", "--hidden", "--glob=!.git", "--no-follow", "--null",
	"--line-number", "--with-filename", "--no-heading", "--color=never",
	"--max-columns=400", "--max-columns-preview", "--max-filesize=4M",
}

// semgrepFlags are fixed: the pinned rules only, no repo ignore files, no metrics or version check.
var semgrepFlags = []string{
	"scan", "--experimental", "--json", "--metrics=off", "--disable-version-check",
	"--no-git-ignore", "--x-ignore-semgrepignore-files", "--timeout=30",
}

// argPath turns a confined path into an argument that can never read as a flag.
func argPath(root, real string) string {
	r := rel(root, real)
	if r == "." {
		return "."
	}
	return "./" + r
}

// fromTool maps a path a tool printed back into the source; one outside it is a containment failure.
func fromTool(tool, root, printed string) (string, error) {
	abs := filepath.Clean(filepath.Join(root, printed))
	if filepath.IsAbs(printed) {
		abs = filepath.Clean(printed)
	}
	if !inside(root, abs) {
		return "", containment{fmt.Sprintf("%s reported %q, outside the source", tool, printed)}
	}
	return rel(root, abs), nil
}

func (s *Server) searchCode(ctx context.Context, in input, maxBytes int) (string, error) {
	if in.Pattern == "" {
		return "", refuse("pattern must be a non-empty string")
	}
	if strings.ContainsRune(in.Pattern, 0) {
		return "", refuse("pattern contains a NUL byte")
	}
	if strings.HasPrefix(in.Pattern, "-") {
		return "", refuse("pattern starts with '-' and could be read as a ripgrep flag; escape it as \\-")
	}
	path := in.Path
	if path == "" {
		path = "."
	}
	real, err := confine(s.root, path)
	if err != nil {
		return "", err
	}
	argv := append([]string{s.Ripgrep}, ripgrepFlags...)
	argv = append(argv, "--regexp="+in.Pattern, "--", argPath(s.root, real))
	res, err := run(ctx, argv, nil, s.root, maxBytes*4, 30*time.Second)
	if err != nil {
		return "", refuse("ripgrep could not start")
	}
	if res.timedOut {
		return "", refuse("ripgrep timed out after 30 s")
	}
	if res.status == 1 && res.stdout == "" {
		return "no matches", nil
	}
	if res.status != 0 && !res.capped {
		return "", refuse("ripgrep failed: %s", firstChars(res.stderr, 500))
	}
	var out []string
	for _, line := range strings.Split(res.stdout, "\n") {
		i := strings.IndexByte(line, 0)
		if i < 0 {
			continue
		}
		p, err := fromTool("ripgrep", s.root, line[:i])
		if err != nil {
			return "", err
		}
		out = append(out, p+":"+line[i+1:])
	}
	return strings.Join(out, "\n"), nil
}

type semgrepOutput struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		End struct {
			Line int `json:"line"`
		} `json:"end"`
		Extra struct {
			Message  string         `json:"message"`
			Severity string         `json:"severity"`
			Metadata map[string]any `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []json.RawMessage `json:"errors"`
}

func (s *Server) semgrepScan(ctx context.Context, in input, _ int) (string, error) {
	path := in.Path
	if path == "" {
		path = "."
	}
	real, err := confine(s.root, path)
	if err != nil {
		return "", err
	}
	argv := append([]string{s.Semgrep}, semgrepFlags...)
	argv = append(argv, "--config="+s.Rules, "--", argPath(s.root, real))
	// semgrep-core runs `uname` at start and loads the bundled libraries beside it.
	env := []string{"HOME=/tmp", "PATH=/usr/bin:/bin", "LD_LIBRARY_PATH=" + filepath.Join(filepath.Dir(s.Semgrep), "libs")}
	res, err := run(ctx, argv, env, s.root, 64<<20, 600*time.Second)
	if err != nil {
		return "", refuse("semgrep could not start")
	}
	if res.timedOut {
		return "", refuse("semgrep timed out after 600 s")
	}
	if res.capped {
		return "", refuse("semgrep output passed 64 MiB; scan a smaller path")
	}
	var parsed semgrepOutput
	if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
		return "", refuse("semgrep failed: %s", lastChars(res.stderr, 500))
	}
	taint := s.taintRules()
	var lines []string
	for _, r := range parsed.Results {
		p, err := fromTool("semgrep", s.root, r.Path)
		if err != nil {
			return "", err
		}
		sev := r.Extra.Severity
		if sev == "" {
			sev = "?"
		}
		tags := []string{sev}
		if taint[r.CheckID] {
			tags = append(tags, "taint")
		}
		tags = append(tags, cwesOf(r.Extra.Metadata)...)
		msg := strings.Join(strings.Fields(r.Extra.Message), " ")
		lines = append(lines, fmt.Sprintf("%s:%d-%d %s (%s): %s", p, r.Start.Line, r.End.Line, r.CheckID, strings.Join(tags, ", "), msg))
	}
	out := "no results"
	if len(lines) > 0 {
		out = strings.Join(lines, "\n")
	}
	if n := len(parsed.Errors); n > 0 {
		out += fmt.Sprintf("\n(%d semgrep errors)", n)
	}
	return out, nil
}

var cweID = regexp.MustCompile(`CWE-\d+`)

// cwesOf lists the CWE ids a Semgrep result's metadata names.
func cwesOf(meta map[string]any) []string {
	var list []any
	switch v := meta["cwe"].(type) {
	case []any:
		list = v
	case string:
		list = []any{v}
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range list {
		s, _ := c.(string)
		if id := cweID.FindString(s); id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

var (
	ruleIDLine = regexp.MustCompile(`^\s*-\s+id:\s*["']?([\w.-]+)`)
	taintLine  = regexp.MustCompile(`^\s+mode:\s*taint\b`)
)

// taintRules reads the ids of taint-mode rules from the rule folder once.
func (s *Server) taintRules() map[string]bool {
	s.taintOnce.Do(func() {
		s.taint = map[string]bool{}
		_ = filepath.WalkDir(s.Rules, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.Contains(p, ".test.") || (!strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml")) {
				return nil
			}
			f, err := os.Open(p) //nolint:gosec // a rule file under the image's own rule folder
			if err != nil {
				return nil
			}
			defer func() { _ = f.Close() }()
			current := ""
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if m := ruleIDLine.FindStringSubmatch(sc.Text()); m != nil {
					current = m[1]
				} else if current != "" && taintLine.MatchString(sc.Text()) {
					s.taint[current] = true
				}
			}
			return nil
		})
	})
	return s.taint
}

func firstChars(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func lastChars(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
