// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package hostinfo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"tailscale.com/util/winutil"
	"tailscale.com/util/winutil/winenv"
)

func init() {
	distroName = lazyDistroName.Get
	osVersion = lazyOSVersion.Get
	packageType = lazyPackageType.Get
}

var (
	lazyDistroName  = &lazyAtomicValue[string]{f: new(distroNameWindows)}
	lazyOSVersion   = &lazyAtomicValue[string]{f: new(osVersionWindows)}
	lazyPackageType = &lazyAtomicValue[string]{f: new(packageTypeWindows)}
)

func distroNameWindows() string {
	if winenv.IsWindowsServer() {
		return "Server"
	}
	return ""
}

// win9xOSVersionInfoA is the plain ANSI OSVERSIONINFO (148 bytes). The EX and
// W variants do not work on 9x; this one is measured working on our Win98 SE
// guest (docs/04 §13) and is what the Go fork itself uses to detect 9x.
type win9xOSVersionInfoA struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]byte
}

// win9xOSVersion is the 9x replacement for the RtlGetNtVersionNumbers path.
//
// go98-patch: RtlGetNtVersionNumbers is an ntdll export. On Win9x it fails
// with #120 (ERROR_CALL_NOT_IMPLEMENTED) and x/sys/windows' LazyProc.Addr()
// PANICS -- observed in-guest 2026-12-06 inside tsnet.Start():
//
//	PANIC winapi error #120
//	  x/sys windows.RtlGetNtVersionNumbers
//	  tailscale.com/hostinfo.osVersionWindows  hostinfo_windows.go:38
//
// This also upholds the standing rule that we never CALL into ntdll on Win9x:
// 98 exposes an ntdll.dll that loads and answers GetProcAddress, but it is not
// the NT module, so a "found" export there is worse than a missing one
// (docs/11 §5.2). Probing with Find() only does GetProcAddress; it never
// transfers control to ntdll.
func win9xOSVersion() string {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc("GetVersionExA")
	if err := proc.Find(); err != nil {
		return ""
	}
	var vi win9xOSVersionInfoA
	vi.dwOSVersionInfoSize = uint32(unsafe.Sizeof(vi))
	r, _, _ := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&vi)))
	if r == 0 {
		return ""
	}
	s := fmt.Sprintf("%d.%d", vi.dwMajorVersion, vi.dwMinorVersion)
	if vi.dwBuildNumber != 0 {
		s += fmt.Sprintf(".%d", vi.dwBuildNumber)
	}
	// szCSDVersion is ANSI on this path ("Service Pack 2" on 98 SE).
	if cs := cstrANSI(vi.szCSDVersion[:]); cs != "" {
		s += " " + cs
	}
	return s
}

// cstrANSI reads a NUL-terminated ANSI string out of a fixed-size byte field.
func cstrANSI(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func osVersionWindows() string {
	if winenv.IsWin9x() { // go98-patch: no NT version APIs on 9x
		return win9xOSVersion()
	}
	major, minor, build := windows.RtlGetNtVersionNumbers()
	s := fmt.Sprintf("%d.%d.%d", major, minor, build)
	// Windows 11 still uses 10 as its major number internally
	if major == 10 {
		if ubr, err := getUBR(); err == nil {
			s += fmt.Sprintf(".%d", ubr)
		}
	}
	return s // "10.0.19041.388", ideally
}

// getUBR obtains a fourth version field, the "Update Build Revision",
// from the registry. This field is only available beginning with Windows 10.
func getUBR() (uint32, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, err
	}
	defer key.Close()

	val, valType, err := key.GetIntegerValue("UBR")
	if err != nil {
		return 0, err
	}
	if valType != registry.DWORD {
		return 0, registry.ErrUnexpectedType
	}

	return uint32(val), nil
}

func packageTypeWindows() string {
	if _, err := os.Stat(`C:\ProgramData\chocolatey\lib\tailscale`); err == nil {
		return "choco"
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	home, _ := os.UserHomeDir()
	if strings.HasPrefix(exe, filepath.Join(home, "scoop", "apps", "tailscale")) {
		return "scoop"
	}
	msiSentinel, _ := winutil.GetRegInteger("MSI")
	if msiSentinel != 1 {
		// Atypical. Not worth trying to detect. Likely open
		// source tailscaled or a developer running by hand.
		return ""
	}
	result := "msi"
	if env, _ := winutil.GetRegString("MSIDist"); env != "" {
		result += "/" + env
	}
	return result
}
