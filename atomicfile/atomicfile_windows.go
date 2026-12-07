// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package atomicfile

import (
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

// go98-patch: ReplaceFileW is an NT 5.0+ API. Both ReplaceFileW and
// ReplaceFileA measured MISS on our Win98 SE guest (T26 matrix, docs/11), and
// the generated wrapper resolves it with LazyProc.Addr(), which *panics* on a
// missing export -- so calling replaceFileW at all kills the process. Observed
// 2026-12-06 inside tsnet.Start(): startLogger -> logpolicy.Config.Save ->
// atomicfile.WriteFile -> rename -> "panic: Failed to find ReplaceFileW
// procedure in kernel32.dll: winapi error #127".
//
// Probe with Find() (returns an error instead of panicking) and fall back to
// os.Rename, which this Go fork already makes work on 9x (fork#22 shims the
// rename path onto MoveFileA; MoveFileExW exists on 98 but is a
// ERROR_CALL_NOT_IMPLEMENTED stub, so os.Rename is the proven route).
// We lose ReplaceFile's attribute/ACL preservation, which is meaningless on a
// FAT32 Win98 box anyway.
var replaceFileProbe = struct {
	once sync.Once
	ok   bool
}{}

// replaceFileUsable reports whether kernel32 really exports ReplaceFileW.
func replaceFileUsable() bool {
	replaceFileProbe.once.Do(func() {
		replaceFileProbe.ok = procReplaceFileW.Find() == nil
	})
	return replaceFileProbe.ok
}

func rename(srcFile, destFile string) error {
	if !replaceFileUsable() {
		return os.Rename(srcFile, destFile)
	}
	// Use replaceFile when possible to preserve the original file's attributes and ACLs.
	err := replaceFile(destFile, srcFile)
	if err == nil {
		return nil
	}
	if err == windows.ERROR_CALL_NOT_IMPLEMENTED {
		// Export present but stubbed -- the other Win9x failure mode (see the
		// MoveFileExA / CLSIDFromString precedents). Degrade instead of failing.
		return os.Rename(srcFile, destFile)
	}
	if err != windows.ERROR_FILE_NOT_FOUND {
		return err
	}
	// destFile doesn't exist. Just do a normal rename.
	return os.Rename(srcFile, destFile)
}

func replaceFile(destFile, srcFile string) error {
	destFile16, err := windows.UTF16PtrFromString(destFile)
	if err != nil {
		return err
	}

	srcFile16, err := windows.UTF16PtrFromString(srcFile)
	if err != nil {
		return err
	}

	return replaceFileW(destFile16, srcFile16, nil, 0, nil, nil)
}
