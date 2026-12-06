package source

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func checkout(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for path, body := range map[string]string{"src/app.ts": "app", ".git/HEAD": "ref", "README.md": "hi"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("src/app.ts", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSnapshotThenUnpack(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "source.tar.gz")
	sha, err := Snapshot(checkout(t), archive)
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	if err := Unpack(archive, sha, scratch); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(Root(scratch), "src", "app.ts")); err != nil || string(b) != "app" {
		t.Fatalf("got %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(Root(scratch), ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".git must not be in the snapshot")
	}
	if l, _ := os.Readlink(filepath.Join(Root(scratch), "link")); l != "src/app.ts" {
		t.Fatalf("symlink became %q", l)
	}
	// A second unpack of the same archive is skipped; a wrong sha256 is refused.
	if err := Unpack(archive, sha, scratch); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(scratch, markerFile))
	if err := Unpack(archive, "deadbeef", scratch); err == nil {
		t.Fatal("want a sha256 mismatch")
	}
}

func TestSnapshotOfMissingCheckout(t *testing.T) {
	if _, err := Snapshot(filepath.Join(t.TempDir(), "gone"), filepath.Join(t.TempDir(), "a.tar.gz")); !errors.Is(err, ErrCheckoutMissing) {
		t.Fatalf("got %v", err)
	}
}
