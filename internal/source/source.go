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

// Snapshot writes checkout (minus .git) to archive as a .tar.gz and returns the archive's sha256.
func Snapshot(checkout, archive string) (string, error) {
	st, err := os.Stat(checkout)
	if err != nil || !st.IsDir() {
		return "", ErrCheckoutMissing
	}
	tmp := archive + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp) }()
	h := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, h))
	tw := tar.NewWriter(gz)
	files, total := 0, int64(0)
	walkErr := filepath.WalkDir(checkout, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(checkout, path)
		if rel == "." {
			return nil
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		// Only folders, regular files and symlinks are kept.
		if !info.Mode().IsDir() && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			return nil
		}
		files++
		if files > maxFiles {
			return fmt.Errorf("checkout has more than %d files", maxFiles)
		}
		link := ""
		if info.Mode()&fs.ModeSymlink != 0 {
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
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
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, src)
		return errors.Join(err, src.Close())
	})
	if err := errors.Join(walkErr, tw.Close(), gz.Close(), f.Sync(), f.Close()); err != nil {
		return "", fmt.Errorf("snapshot: %w", err)
	}
	if err := os.Rename(tmp, archive); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Hash returns the sha256 of a file.
func Hash(path string) (string, error) {
	f, err := os.Open(path)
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

// Unpack makes scratch/src hold the archive with the given sha256; it does nothing when it already does.
func Unpack(archive, sha, scratch string) error {
	if cur, err := os.ReadFile(filepath.Join(scratch, markerFile)); err == nil && strings.TrimSpace(string(cur)) == sha {
		return nil
	}
	got, err := Hash(archive)
	if err != nil {
		return err
	}
	if got != sha {
		return fmt.Errorf("archive sha256 %s does not match the scan's %s", got, sha)
	}
	_ = os.Remove(filepath.Join(scratch, markerFile))
	next := filepath.Join(scratch, srcDir+".next")
	if err := os.RemoveAll(next); err != nil {
		return err
	}
	if err := extract(archive, next); err != nil {
		return err
	}
	old := filepath.Join(scratch, srcDir+".old")
	_ = os.RemoveAll(old)
	if err := os.Rename(Root(scratch), old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(next, Root(scratch)); err != nil {
		return err
	}
	_ = os.RemoveAll(old)
	return os.WriteFile(filepath.Join(scratch, markerFile), []byte(sha+"\n"), 0o644)
}

// extract unpacks a .tar.gz into dest, refusing members that would land outside it.
func extract(archive, dest string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(hdr.Name))
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(filepath.Separator)) {
			return fmt.Errorf("archive member %q leaves the folder", hdr.Name)
		}
		target := filepath.Join(dest, name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			err = writeFile(target, tr)
		case tar.TypeSymlink:
			// Symlinks stay as links; the tools refuse any that resolve outside the source.
			if err = os.MkdirAll(filepath.Dir(target), 0o755); err == nil {
				err = os.Symlink(hdr.Linkname, target)
			}
		}
		if err != nil {
			return err
		}
	}
}

func writeFile(target string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, r)
	return errors.Join(err, out.Close())
}
