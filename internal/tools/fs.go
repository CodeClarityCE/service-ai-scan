package tools

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// refusal is a tool error the model sees; containment means a tool saw past the source.
type refusal struct{ msg string }

func (r refusal) Error() string { return r.msg }

type containment struct{ msg string }

func (c containment) Error() string { return c.msg }

func refuse(format string, a ...any) error { return refusal{fmt.Sprintf(format, a...)} }

func inside(root, path string) bool {
	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

// CheckPath is the worker's lexical check of a model-supplied path, before any call is sent.
func CheckPath(path string) error {
	if path == "" {
		return refuse("path must be a non-empty string")
	}
	if strings.ContainsRune(path, 0) {
		return refuse("path contains a NUL byte")
	}
	if filepath.IsAbs(path) {
		return refuse("path must be relative to the project root")
	}
	if clean := filepath.Clean(path); clean == ".." || strings.HasPrefix(clean, "../") {
		return refuse("path leaves the source")
	}
	return nil
}

// confine resolves a model-supplied path inside root, symlinks included.
func confine(root, path string) (string, error) {
	if err := CheckPath(path); err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, path))
	if err != nil {
		return "", refuse("no such file or directory")
	}
	if !inside(root, real) {
		return "", refuse("path resolves outside the source through a symlink")
	}
	return real, nil
}

func rel(root, real string) string {
	r, _ := filepath.Rel(root, real)
	return r
}

func readFile(root string, in input) (string, error) {
	real, err := confine(root, in.Path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() {
		return "", refuse("not a regular file")
	}
	data, err := os.ReadFile(real) //nolint:gosec // confine resolved real inside root, on a read-only mount
	if err != nil {
		return "", refuse("file cannot be read")
	}
	lines := strings.Split(string(data), "\n")
	start, end := 1, len(lines)
	if in.StartLine != nil && *in.StartLine > 1 {
		start = *in.StartLine
	}
	if in.EndLine != nil && *in.EndLine >= 1 && *in.EndLine < end {
		end = *in.EndLine
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (lines %d-%d of %d)", rel(root, real), start, end, len(lines))
	for i := start; i <= end; i++ {
		fmt.Fprintf(&b, "\n%5d| %s", i, lines[i-1])
	}
	return b.String(), nil
}

func listDirectory(root string, in input) (string, error) {
	path := in.Path
	if path == "" {
		path = "."
	}
	real, err := confine(root, path)
	if err != nil {
		return "", err
	}
	entries, err := os.ReadDir(real)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return "", refuse("not a directory")
		}
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		switch {
		case e.Type()&os.ModeSymlink != 0:
			names = append(names, e.Name()+"@")
		case e.IsDir():
			names = append(names, e.Name()+"/")
		default:
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	head := rel(root, real)
	return head + "\n" + strings.Join(names, "\n"), nil
}
