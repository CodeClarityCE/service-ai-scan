package source

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func checkout(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for path, body := range map[string]string{"src/app.ts": "app", ".git/HEAD": "ref", "README.md": "hi"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(body), 0o600); err != nil {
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
	// Symlinks are not stored, so an archive never carries one.
	if _, err := os.Lstat(filepath.Join(Root(scratch), "link")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlink must not be in the snapshot: %v", err)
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

// entry is one member of a hand-built archive.
type entry struct {
	name, link, body string
	kind             byte
}

// craft writes a .tar.gz holding entries as given, and returns its path and sha256.
func craft(t *testing.T, entries []entry) (string, string) {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "evil.tar.gz")
	f, err := os.Create(archive) //nolint:gosec // a file in the test's own temp folder
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Linkname: e.link, Typeflag: e.kind, Mode: 0o644, Size: int64(len(e.body))}
		if e.kind != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.kind == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := errors.Join(tw.Close(), gz.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	sha, err := Hash(archive)
	if err != nil {
		t.Fatal(err)
	}
	return archive, sha
}

func TestUnpackRefusesMembersOutsideTheRoot(t *testing.T) {
	for name, member := range map[string]string{
		"absolute":  "/tmp/evil.txt",
		"parent":    "../evil.txt",
		"nested up": "src/../../evil.txt",
	} {
		t.Run(name, func(t *testing.T) {
			archive, sha := craft(t, []entry{{name: member, body: "x", kind: tar.TypeReg}})
			scratch := filepath.Join(t.TempDir(), "scratch")
			if err := os.Mkdir(scratch, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := Unpack(archive, sha, scratch); err == nil {
				t.Fatal("want the member refused")
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(scratch), "evil.txt")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a file was written outside the scratch folder")
			}
		})
	}
}

func TestUnpackSkipsLinks(t *testing.T) {
	outside := t.TempDir()
	archive, sha := craft(t, []entry{
		{name: "escape", link: outside, kind: tar.TypeSymlink},
		{name: "escape/planted.txt", body: "x", kind: tar.TypeReg},
		{name: "up", link: "..", kind: tar.TypeSymlink},
		{name: "hard", link: "/etc/passwd", kind: tar.TypeLink},
		{name: "src/app.ts", body: "app", kind: tar.TypeReg},
	})
	scratch := t.TempDir()
	if err := Unpack(archive, sha, scratch); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "planted.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was written through an archive symlink")
	}
	for _, name := range []string{"up", "hard"} {
		if _, err := os.Lstat(filepath.Join(Root(scratch), name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("link %s must be skipped: %v", name, err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(Root(scratch), "escape")); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("symlink escape must be skipped")
	}
	if b, err := os.ReadFile(filepath.Join(Root(scratch), "src", "app.ts")); err != nil || string(b) != "app" {
		t.Fatalf("got %q %v", b, err)
	}
}
