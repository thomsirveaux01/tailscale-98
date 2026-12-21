// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package taildrop

// recv9x.go — go98 (g98#84): the local Taildrop RECEIVE switch and destination
// folder, persisted in HKLM\Software\Ts98\Settings and surfaced to the app by
// the daemon's /settings endpoint (cmd/tailscaled/trayapi9x.go).
//
// WHY A LOCAL SWITCH. Upstream gates receiving on the control plane's
// FileSharing capability alone; the modern clients expose an extra local
// "receive files" toggle. 9x has no settings UI of its own, so the switch
// lives here and the TS98 app renders it. Default is OFF (human 2026-12-15):
// a node receives nothing until the user turns it on.
//
// WHY A DIRECT FILE ROOT. Without one, received files are staged under the
// state dir and enumerated through the LocalAPI — useless to a person on 98.
// RecvDir9x gives every receive a real folder (default: the current user's
// My Documents via the shell, plus \Taildrop — g98#106; the literal
// C:\My Documents\Taildrop is only the last-resort fallback when the shell
// call fails), so files simply appear where the user can see them. A changed
// folder takes effect at the next node start: SetDirectFileRoot is a start-time knob
// upstream, and restarting the daemon is a normal operation on 98.
//
// Registry access is raw advapi32 syscalls, the pattern proven on 9x by
// ts98/internal/netconf — golang.org/x/sys/windows/registry is not exercised
// by our build anywhere else.

import (
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	ts98SettingsKey9x = `Software\Ts98\Settings`

	// DefaultRecvDir9x is the last-resort receive folder when both the user's
	// choice and the shell-resolved default are unavailable — 98's My Documents
	// is C:\My Documents for the common single-user case (KB Q195110).
	DefaultRecvDir9x = `C:\My Documents\Taildrop`

	csidlPersonal9x = 0x0005
)

var (
	recvAllowed9x          atomic.Bool
	advapi329x             = syscall.NewLazyDLL("advapi32.dll")
	procRegCreateKeyExA9x  = advapi329x.NewProc("RegCreateKeyExA")
	procRegQueryValueExA9x = advapi329x.NewProc("RegQueryValueExA")
	procRegSetValueExA9x   = advapi329x.NewProc("RegSetValueExA")
	procRegCloseKey9x      = advapi329x.NewProc("RegCloseKey")

	// shell32: the per-user My Documents lookup. These exact export names are
	// proven loadable on both platforms — the shipped TS98WIN.EXE imports the
	// same two from SHELL32.dll and runs on 98 SE and W2K alike (measured from
	// its import table, 2026-12-21).
	shell329x                   = syscall.NewLazyDLL("shell32.dll")
	procSHGetSpecialFolderLoc9x = shell329x.NewProc("SHGetSpecialFolderLocation")
	procSHGetPathFromIDListA9x  = shell329x.NewProc("SHGetPathFromIDListA")
)

// shellMyDocsTaildrop9x resolves the current user's My Documents through the
// shell and appends \Taildrop: C:\My Documents\Taildrop on 98, and
// C:\Documents and Settings\<user>\My Documents\Taildrop on NT (the app's
// settings picker has always resolved it this way — g98#84 — so the daemon's
// default now agrees with what the UI shows instead of assuming the 98 path).
// Empty string on any failure, so callers can fall back.
func shellMyDocsTaildrop9x() string {
	var pidl uintptr
	// SHGetSpecialFolderLocation(NULL, CSIDL_PERSONAL, LPITEMIDLIST*) -> HRESULT
	if res, _, _ := syscall.SyscallN(procSHGetSpecialFolderLoc9x.Addr(), 0,
		csidlPersonal9x, uintptr(unsafe.Pointer(&pidl))); res != 0 || pidl == 0 {
		return ""
	}
	var buf [260]byte
	// SHGetPathFromIDListA(LPCITEMIDLIST, LPSTR) -> BOOL
	if res, _, _ := syscall.SyscallN(procSHGetPathFromIDListA9x.Addr(), pidl,
		uintptr(unsafe.Pointer(&buf[0]))); res == 0 {
		return ""
	}
	p := toASCIIZ9x(buf[:])
	if p == "" {
		return ""
	}
	return p + `\Taildrop`
}

const (
	hklmRoot9x      = uintptr(0x80000002)
	keyWrite9x      = uintptr(0x000F003F) // KEY_ALL_ACCESS; 98 has no ACLs to respect
	regSz9x         = uintptr(1)
	settingsValRecv = "TaildropRecv"
	settingsValDir  = "TaildropDir"
)

// ts98OpenSettings9x opens (creating if absent) our settings key.
func ts98OpenSettings9x() (uintptr, bool) {
	path, _ := syscall.BytePtrFromString(ts98SettingsKey9x)
	var h uintptr
	// nine arguments, matching t98setup's proven writeRunKey call:
	// hKey, subKey, reserved, class, options, desired, SECURITY, phkResult, disposition
	res, _, _ := syscall.SyscallN(procRegCreateKeyExA9x.Addr(), hklmRoot9x,
		uintptr(unsafe.Pointer(path)), 0, 0, 0, keyWrite9x, 0,
		uintptr(unsafe.Pointer(&h)), 0)
	if res != 0 {
		return 0, false
	}
	return h, true
}

func ts98CloseKey9x(h uintptr) {
	syscall.Syscall(procRegCloseKey9x.Addr(), 1, h, 0, 0)
}

// ts98GetRegStr9x reads one REG_SZ; missing key or value yields "".
func ts98GetRegStr9x(name string) string {
	h, ok := ts98OpenSettings9x()
	if !ok {
		return ""
	}
	defer ts98CloseKey9x(h)
	n, _ := syscall.BytePtrFromString(name)
	var buf [512]byte
	lr := uint32(len(buf))
	// RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData)
	res, _, _ := syscall.SyscallN(procRegQueryValueExA9x.Addr(), h,
		uintptr(unsafe.Pointer(n)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&lr)))
	if res != 0 {
		return ""
	}
	return toASCIIZ9x(buf[:lr])
}

// toASCIIZ9x trims a registry string at its first NUL.
func toASCIIZ9x(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// ts98SetRegStr9x writes one REG_SZ (one terminating NUL, as 98's own writers do).
func ts98SetRegStr9x(name, val string) bool {
	h, ok := ts98OpenSettings9x()
	if !ok {
		return false
	}
	defer ts98CloseKey9x(h)
	n, _ := syscall.BytePtrFromString(name)
	v := append([]byte(val), 0)
	// RegSetValueExA(hKey, lpValueName, Reserved, dwType, lpData, cbData)
	res, _, _ := syscall.SyscallN(procRegSetValueExA9x.Addr(), h,
		uintptr(unsafe.Pointer(n)), 0, regSz9x,
		uintptr(unsafe.Pointer(&v[0])), uintptr(len(v)))
	return res == 0
}

func init() {
	recvAllowed9x.Store(ts98GetRegStr9x(settingsValRecv) == "1")
}

// RecvAllowed9x reports whether this node may receive Taildrop files.
func RecvAllowed9x() bool { return recvAllowed9x.Load() }

// SetRecvAllowed9x flips the runtime switch and persists it; the bool
// reports whether the persist succeeded (guest-measured 2026-12-16: a
// silently-failed persist looks identical to success until the next restart).
func SetRecvAllowed9x(on bool) bool {
	recvAllowed9x.Store(on)
	v := "0"
	if on {
		v = "1"
	}
	return ts98SetRegStr9x(settingsValRecv, v)
}

// RecvDir9x is the effective receive folder: the user's choice, then the
// shell-resolved per-user My Documents\Taildrop, then the literal fallback.
// Always non-empty on Windows.
func RecvDir9x() string {
	if d := ts98GetRegStr9x(settingsValDir); d != "" {
		return d
	}
	if d := shellMyDocsTaildrop9x(); d != "" {
		return d
	}
	return DefaultRecvDir9x
}

// SetRecvDir9x persists a folder choice; it applies at the next node start.
func SetRecvDir9x(dir string) bool {
	if dir == "" {
		return false
	}
	return ts98SetRegStr9x(settingsValDir, dir)
}
