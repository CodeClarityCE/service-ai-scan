package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommit(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"a commit":          {map[string]string{"HEAD": a + "\n"}, a},
		"a branch":          {map[string]string{"HEAD": "ref: refs/heads/feature/x\n", "refs/heads/feature/x": b + "\n"}, b},
		"a packed branch":   {map[string]string{"HEAD": "ref: refs/heads/main\n", "packed-refs": "# pack-refs with: peeled\n" + a + " refs/heads/dev\n" + b + " refs/heads/main\n"}, b},
		"an unborn branch":  {map[string]string{"HEAD": "ref: refs/heads/main\n"}, ""},
		"a path outside":    {map[string]string{"HEAD": "ref: refs/heads/../../../../secret\n"}, ""},
		"something else":    {map[string]string{"HEAD": "nonsense"}, ""},
		"no git repository": {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "secret"), []byte(a), 0o600); err != nil {
				t.Fatal(err)
			}
			for path, body := range c.files {
				full := filepath.Join(dir, ".git", path)
				if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := Commit(dir); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
