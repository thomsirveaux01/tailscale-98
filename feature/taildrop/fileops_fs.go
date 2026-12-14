// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//go:build !android

package taildrop

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

var renameMu sync.Mutex

// fsFileOps implements FileOps using the local filesystem rooted at a directory.
// It is used on non-Android platforms.
//
// Win9x fork (g98#59): upstream roots every operation in an [os.Root]
// (os.OpenRoot), which on Windows opens the root directory with
// FILE_FLAG_BACKUP_SEMANTICS — a flag 9x rejects — and whose directory
// listing depends on Vista-only GetFileInformationByHandleEx. This layer is
// therefore dropped entirely: FAT carries no symlinks for it to confine, and
// every method already validates the base name through joinDir before an
// absolute path is built. Directory enumeration and rename live in
// fileops_fs_windows.go (ANSI kernel32, because the W forms are #120 stubs on
// 9x) and fileops_fs_other.go. Name validation, the resume-offset dance and
// the dedup-on-rename retry are unchanged from upstream.
type fsFileOps struct {
	rootDir string
}

func init() {
	newFileOps = func(dir string) (FileOps, error) {
		if dir == "" {
			return nil, errors.New("rootDir cannot be empty")
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir %q: %w", dir, err)
		}
		return &fsFileOps{rootDir: dir}, nil
	}
}

// full validates name as a base name and joins it onto the root directory.
func (f *fsFileOps) full(name string) (string, error) {
	return joinDir(f.rootDir, name)
}

func (f *fsFileOps) OpenWriter(name string, offset int64, perm os.FileMode) (io.WriteCloser, string, error) {
	path, err := f.full(name)
	if err != nil {
		return nil, "", err
	}
	fi, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, perm)
	if err != nil {
		return nil, "", err
	}
	if offset != 0 {
		curr, err := fi.Seek(0, io.SeekEnd)
		if err != nil {
			fi.Close()
			return nil, "", err
		}
		if offset < 0 || offset > curr {
			fi.Close()
			return nil, "", fmt.Errorf("offset %d out of range", offset)
		}
		if _, err := fi.Seek(offset, io.SeekStart); err != nil {
			fi.Close()
			return nil, "", err
		}
		if err := fi.Truncate(offset); err != nil {
			fi.Close()
			return nil, "", err
		}
	}
	return fi, path, nil
}

func (f *fsFileOps) Remove(name string) error {
	path, err := f.full(name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

// Rename moves the partial file into its final name.
// newName must be a base name (not absolute or containing path separators).
// It will retry up to 10 times, de-dup same-checksum files, etc.
func (f *fsFileOps) Rename(oldPath, newName string) (newPath string, err error) {
	if filepath.IsAbs(newName) || strings.ContainsRune(newName, os.PathSeparator) {
		return "", fmt.Errorf("invalid newName %q: must not be an absolute path or contain path separators", newName)
	}
	oldName, err := joinDir("", filepath.Base(oldPath))
	if err != nil {
		return "", fmt.Errorf("invalid oldPath %q: %w", oldPath, err)
	}
	oldFull, err := f.full(oldName)
	if err != nil {
		return "", err
	}
	dstName := newName
	dstFull, err := f.full(dstName)
	if err != nil {
		return "", err
	}

	st, err := os.Stat(oldFull)
	if err != nil {
		return "", err
	}
	wantSize := st.Size()

	const maxRetries = 10
	for range maxRetries {
		renameMu.Lock()
		fi, statErr := os.Stat(dstFull)
		// Rename the partial file as the destination file if it doesn't exist.
		// Otherwise, it returns the length of the current destination file.
		if os.IsNotExist(statErr) {
			err = renameFile(oldFull, dstFull)
			renameMu.Unlock()
			if err != nil {
				return "", err
			}
			return dstFull, nil
		}
		if statErr != nil {
			renameMu.Unlock()
			return "", statErr
		}
		gotSize := fi.Size()
		renameMu.Unlock()

		// Avoid the final rename if a destination file has the same contents.
		//
		// Note: this is best effort and copying files from iOS from the Media Library
		// results in processing on the iOS side which means the size and shas of the
		// same file can be different.
		if gotSize == wantSize {
			sumP, err := f.sha256File(oldName)
			if err != nil {
				return "", err
			}
			sumD, err := f.sha256File(dstName)
			if err != nil {
				return "", err
			}
			if bytes.Equal(sumP[:], sumD[:]) {
				if err := f.Remove(oldName); err != nil {
					return "", err
				}
				return dstFull, nil
			}
		}

		// Choose a new destination filename and try again.
		dstName = nextFilename(dstName)
		dstFull, err = f.full(dstName)
		if err != nil {
			return "", err
		}
	}

	return "", fmt.Errorf("too many retries trying to rename %q to %q", oldPath, newName)
}

// sha256File computes the SHA‑256 of a file.
func (f *fsFileOps) sha256File(name string) (sum [sha256.Size]byte, _ error) {
	p, err := f.full(name)
	if err != nil {
		return sum, err
	}
	file, err := os.Open(p)
	if err != nil {
		return sum, err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (f *fsFileOps) ListFiles() ([]string, error) {
	// Recreate the root if it vanished, mirroring upstream's per-operation
	// root() behaviour.
	if err := os.MkdirAll(f.rootDir, 0o700); err != nil {
		return nil, err
	}
	return listRegularFiles(f.rootDir)
}

func (f *fsFileOps) Stat(name string) (fs.FileInfo, error) {
	path, err := f.full(name)
	if err != nil {
		return nil, err
	}
	return os.Stat(path)
}

func (f *fsFileOps) OpenReader(name string) (io.ReadCloser, error) {
	path, err := f.full(name)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// joinDir is like [filepath.Join] but returns an error if baseName is too long,
// is a relative path instead of a basename, or is otherwise invalid or unsafe for incoming files.
func joinDir(dir, baseName string) (string, error) {
	if !utf8.ValidString(baseName) ||
		strings.TrimSpace(baseName) != baseName ||
		len(baseName) > 255 {
		return "", ErrInvalidFileName
	}
	// TODO: validate unicode normalization form too? Varies by platform.
	clean := path.Clean(baseName)
	if clean != baseName || clean == "." || clean == ".." {
		return "", ErrInvalidFileName
	}
	for _, r := range baseName {
		if !validFilenameRune(r) {
			return "", ErrInvalidFileName
		}
	}
	if !filepath.IsLocal(baseName) {
		return "", ErrInvalidFileName
	}
	return filepath.Join(dir, baseName), nil
}