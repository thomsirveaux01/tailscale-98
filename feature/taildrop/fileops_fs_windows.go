// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Win9x fork (g98#59): Windows platform hooks for fsFileOps.
//
// Both operations go through the ANSI kernel32 entry points, called directly:
//   - the W forms of FindFirstFile/FindNextFile are #120 stubs on 9x, and
//     (*os.File).ReadDir — the portable spelling — needs the Vista-only
//     GetFileInformationByHandleEx, so neither is usable there;
//   - os.Rename routes to MoveFileW, which is likewise a 9x stub.
// The ANSI entry points are valid on the NT family too (kernel32 maps them),
// so this file is correct on every Windows the fork could be built for.

package taildrop

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	maxPathA              = 260
	fileAttributeDirectory = 0x10
	errorNoMoreFiles       = syscall.ERROR_NO_MORE_FILES
)

var (
	modkernel32ts98     = syscall.NewLazyDLL("kernel32.dll")
	procFindFirstFileA  = modkernel32ts98.NewProc("FindFirstFileA")
	procFindNextFileA   = modkernel32ts98.NewProc("FindNextFileA")
	procMoveFileA       = modkernel32ts98.NewProc("MoveFileA")
)

// win32finddataa mirrors the documented WIN32_FIND_DATAA layout:
// attributes + 3 FILETIMEs + size + 2 reserved DWORDs, then the two names.
type win32finddataa struct {
	dwFileAttributes    uint32
	ftCreationTime      syscall.Filetime
	ftLastAccessTime    syscall.Filetime
	ftLastWriteTime     syscall.Filetime
	nFileSizeHigh       uint32
	nFileSizeLow        uint32
	dwReserved0         uint32
	dwReserved1         uint32
	cFileName           [maxPathA]byte
	cAlternateFileName  [14]byte
}

// listRegularFiles returns the base names of the regular files in dir.
func listRegularFiles(dir string) ([]string, error) {
	pattern, err := syscall.BytePtrFromString(dir + `\*`)
	if err != nil {
		return nil, err
	}
	var data win32finddataa
	r1, _, e1 := syscall.SyscallN(procFindFirstFileA.Addr(),
		uintptr(unsafe.Pointer(pattern)), uintptr(unsafe.Pointer(&data)))
	runtime.KeepAlive(pattern)
	runtime.KeepAlive(&data)
	h := syscall.Handle(r1)
	if h == syscall.InvalidHandle {
		return nil, os.NewSyscallError("findfirstfilea", e1)
	}
	defer syscall.FindClose(h)

	var names []string
	for {
		if data.dwFileAttributes&fileAttributeDirectory == 0 {
			n := 0
			for n < len(data.cFileName) && data.cFileName[n] != 0 {
				n++
			}
			names = append(names, string(data.cFileName[:n]))
		}
		r1, _, e1 := syscall.SyscallN(procFindNextFileA.Addr(),
			uintptr(h), uintptr(unsafe.Pointer(&data)))
		runtime.KeepAlive(&data)
		if r1 == 0 {
			if e1 == errorNoMoreFiles {
				return names, nil
			}
			return names, os.NewSyscallError("findnextfilea", e1)
		}
	}
}

// renameFile moves oldPath to newPath, replacing an existing destination the
// way os.Rename documents on Windows. Callers guard against a live
// destination with their own Stat + lock, exactly as upstream does.
func renameFile(oldPath, newPath string) error {
	from, err := syscall.BytePtrFromString(oldPath)
	if err != nil {
		return err
	}
	to, err := syscall.BytePtrFromString(newPath)
	if err != nil {
		return err
	}
	r1, _, e1 := syscall.SyscallN(procMoveFileA.Addr(),
		uintptr(unsafe.Pointer(from)), uintptr(unsafe.Pointer(to)))
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	if r1 == 0 {
		return os.NewSyscallError("movefilea", e1)
	}
	return nil
}