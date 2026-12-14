// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//go:build !android

// Win9x fork (g98#59): upstream's fileops_fs_test.go tested os.Root symlink
// confinement. That layer is gone here (FAT has no symlinks, and the root
// open is a 9x dead end), so these tests cover the behaviour that remains:
// the write/resume/rename/list/remove round trip and name validation.

package taildrop

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func newTestOps(t *testing.T) (FileOps, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "taildrop")
	fops, err := newFileOps(dir)
	if err != nil {
		t.Fatalf("newFileOps(%q): %v", dir, err)
	}
	return fops, dir
}

func writeFile(t *testing.T, fops FileOps, name, content string) {
	t.Helper()
	wc, path, err := fops.OpenWriter(name, 0, 0o600)
	if err != nil {
		t.Fatalf("OpenWriter(%q): %v", name, err)
	}
	if _, err := io.WriteString(wc, content); err != nil {
		t.Fatalf("write %q: %v", name, err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("close %q: %v", name, err)
	}
	if filepath.Base(path) != name {
		t.Fatalf("OpenWriter returned path %q, want base %q", path, name)
	}
}

func TestRoundTrip(t *testing.T) {
	fops, _ := newTestOps(t)
	writeFile(t, fops, "hello.txt", "taildrop!")

	fi, err := fops.Stat("hello.txt")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if fi.Size() != 9 {
		t.Fatalf("size = %d, want 9", fi.Size())
	}

	rc, err := fops.OpenReader("hello.txt")
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	b, err := io.ReadAll(rc)
	rc.Close()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(b, []byte("taildrop!")) {
		t.Fatalf("content = %q", b)
	}

	names, err := fops.ListFiles()
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(names) != 1 || names[0] != "hello.txt" {
		t.Fatalf("ListFiles = %v, want [hello.txt]", names)
	}

	if err := fops.Remove("hello.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := fops.Stat("hello.txt"); !os.IsNotExist(err) {
		t.Fatalf("Stat after Remove: %v, want IsNotExist", err)
	}
}

func TestOpenWriterResumeOffset(t *testing.T) {
	fops, _ := newTestOps(t)
	writeFile(t, fops, "f.partial", "0123456789")

	// Resume at offset 4: truncate back to 4, then append.
	wc, _, err := fops.OpenWriter("f.partial", 4, 0o600)
	if err != nil {
		t.Fatalf("OpenWriter(offset 4): %v", err)
	}
	if _, err := io.WriteString(wc, "AB"); err != nil {
		t.Fatal(err)
	}
	wc.Close()

	rc, err := fops.OpenReader("f.partial")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "0123AB" {
		t.Fatalf("content = %q, want %q", b, "0123AB")
	}

	// An offset past the end is rejected.
	if _, _, err := fops.OpenWriter("f.partial", 99, 0o600); err == nil {
		t.Fatal("OpenWriter(past end) succeeded, want error")
	}
}

func TestRename(t *testing.T) {
	fops, dir := newTestOps(t)
	writeFile(t, fops, "f.partial", "payload")

	newPath, err := fops.Rename(filepath.Join(dir, "f.partial"), "final.txt")
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if filepath.Base(newPath) != "final.txt" {
		t.Fatalf("Rename returned %q", newPath)
	}
	if _, err := fops.Stat("f.partial"); !os.IsNotExist(err) {
		t.Fatalf("partial still present after rename: %v", err)
	}
}

func TestNameValidation(t *testing.T) {
	fops, dir := newTestOps(t)
	// go98 (g98#61): '?' and non-ASCII are rejected on 9x — FAT/ANSI cannot
	// carry them, and upstream let them through to a confusing winapi #2.
	for _, bad := range []string{"", ".", "..", "../escape", `a\b`, "a/b", " leading", "q?mark.png", "éç.txt", "emoji-🎮.txt"} {
		if _, _, err := fops.OpenWriter(bad, 0, 0o600); err == nil {
			t.Errorf("OpenWriter(%q) succeeded, want error", bad)
		}
		if _, err := fops.Rename(filepath.Join(dir, "x"), bad); err == nil {
			t.Errorf("Rename to %q succeeded, want error", bad)
		}
	}
}