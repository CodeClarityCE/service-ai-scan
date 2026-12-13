// Package source copies a checkout into a scan's archive and unpacks it for the tools.
package source

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrCheckoutMissing means the analysis checkout is gone from disk.
var ErrCheckoutMissing = errors.New("checkout is missing")

// Limits on what a snapshot may hold.
const (
	maxFiles      = 200_000
	maxTotalBytes = 2 << 30
)

// Snapshot writes checkout (minus .git and symlinks) to archive as a .tar.gz and returns the archive's sha256.
func Snapshot(checkout, archive string) (string, error) {
	st, err := os.Stat(checkout)
	if err != nil || !st.IsDir() {
		return "", ErrCheckoutMissing
	}
	src, err := os.OpenRoot(checkout)
	if err != nil {
		return "", ErrCheckoutMissing
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenRoot(filepath.Dir(archive))
	if err != nil {
		return "", err
	}
	defer func() { _ = dst.Close() }()
	name := filepath.Base(archive)
	tmp := name + ".tmp"
	f, err := dst.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = dst.Remove(tmp) }()
	h := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, h))
	tw := tar.NewWriter(gz)
	files, total := 0, int64(0)
	walkErr := fs.WalkDir(src.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// Only folders and regular files are kept; symlinks could point anywhere once unpacked.
		if !info.Mode().IsDir() && !info.Mode().IsRegular() {
			return nil
		}
		files++
		if files > maxFiles {
			return fmt.Errorf("checkout has more than %d files", maxFiles)
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = rel
		hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
		hdr.ModTime = hdr.ModTime.UTC()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		total += info.Size()
		if total > maxTotalBytes {
			return fmt.Errorf("checkout is larger than %d bytes", maxTotalBytes)
		}
		in, err := src.Open(rel)
		if err != nil {
			return err
		}
		_, err = io.CopyN(tw, in, info.Size())
		return errors.Join(err, in.Close())
	})
	if err := errors.Join(walkErr, tw.Close(), gz.Close(), f.Sync(), f.Close()); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	if err := dst.Rename(tmp, name); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// openFile opens path read-only without following a symlink out of its folder.
func openFile(path string) (*os.File, error) {
	return os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
}

// Hash returns the sha256 of a file.
func Hash(path string) (string, error) {
	f, err := openFile(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const (
	srcDir     = "src"
	markerFile = "source.sha256"
)

// Root is where the unpacked source sits inside a scratch folder.
func Root(scratch string) string { return filepath.Join(scratch, srcDir) }

// The tools container reads the unpacked source under another uid in dev (the dev worker runs as root),
// so the tree stays world-readable; the scratch volume is mounted only in the worker and its tools container.
const (
	dirMode  = 0o755
	fileMode = 0o644
)

// Unpack makes scratch/src hold the archive with the given sha256; it does nothing when it already does.
func Unpack(archive, sha, scratch string) error {
	root, err := os.OpenRoot(scratch)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if cur, err := root.ReadFile(markerFile); err == nil && strings.TrimSpace(string(cur)) == sha {
		return nil
	}
	got, err := Hash(archive)
	if err != nil {
		return err
	}
	if got != sha {
		return fmt.Errorf("archive sha256 %s does not match the scan's %s", got, sha)
	}
	_ = root.Remove(markerFile)
	next, old := srcDir+".next", srcDir+".old"
	if err := root.RemoveAll(next); err != nil {
		return err
	}
	if err := extract(archive, root, next); err != nil {
		return err
	}
	_ = root.RemoveAll(old)
	if err := root.Rename(srcDir, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := root.Rename(next, srcDir); err != nil {
		return err
	}
	_ = root.RemoveAll(old)
	return root.WriteFile(markerFile, []byte(sha+"\n"), fileMode)
}

// extract unpacks a .tar.gz into dir under parent. It refuses members that would land outside it
// and skips links, so nothing it writes can point or resolve outside the folder.
func extract(archive string, parent *os.Root, dir string) error {
	f, err := openFile(archive)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	if err := parent.Mkdir(dir, dirMode); err != nil {
		return err
	}
	dest, err := parent.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = dest.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name, ok := memberName(hdr.Name)
		if !ok {
			return fmt.Errorf("archive member %q leaves the folder", hdr.Name)
		}
		if name == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = dest.MkdirAll(name, dirMode)
		case tar.TypeReg:
			err = writeFile(dest, name, tr)
		}
		if err != nil {
			return err
		}
	}
}

// memberName turns an archive member name into a local relative path, or reports that it escapes.
func memberName(raw string) (string, bool) {
	name := filepath.Clean(filepath.FromSlash(raw))
	if name != "." && !filepath.IsLocal(name) {
		return "", false
	}
	return name, true
}

func writeFile(dest *os.Root, name string, r io.Reader) error {
	if dir := filepath.Dir(name); dir != "." {
		if err := dest.MkdirAll(dir, dirMode); err != nil {
			return err
		}
	}
	out, err := dest.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, r)
	return errors.Join(err, out.Close())
}
