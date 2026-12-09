package source

import (
	"io"
	"os"
	"regexp"
	"strings"
)

var (
	commitID  = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	branchRef = regexp.MustCompile(`^refs/heads/[^\s\\]+$`)
)

// maxRefsBytes bounds packed-refs, which lists every ref of a repository.
const maxRefsBytes = 8 << 20

// Commit returns the commit a git checkout is at, or "" when it cannot tell.
func Commit(checkout string) string {
	root, err := os.OpenRoot(checkout)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	head := readRef(root, ".git/HEAD")
	ref, onBranch := strings.CutPrefix(head, "ref: ")
	if !onBranch {
		return onlyCommit(head)
	}
	if !branchRef.MatchString(ref) {
		return ""
	}
	if id := onlyCommit(readRef(root, ".git/"+ref)); id != "" {
		return id
	}
	for line := range strings.Lines(readRef(root, ".git/packed-refs")) {
		if id, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name == ref {
			return onlyCommit(id)
		}
	}
	return ""
}

func onlyCommit(s string) string {
	if commitID.MatchString(s) {
		return s
	}
	return ""
}

// readRef reads a small git file inside the checkout, or "" when it is missing.
func readRef(root *os.Root, name string) string {
	f, err := root.Open(name)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxRefsBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
