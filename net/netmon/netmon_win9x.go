// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// go98-patch: Win9x (Windows 95/98/ME) support for the network monitor.
//
// The Windows monitor is built entirely on NT network-change notifications
// (iphlpapi's Notify*IpInterfaceChange family, reached through winipcfg). On
// Windows 9x those APIs are not merely missing -- measured on our Win98 SE
// guest (docs/14 §6), iphlpapi!NotifyUnicastIpAddressChange's GetProcAddress
// fails with ERROR_CALL_NOT_IMPLEMENTED (#120), and x/sys/windows resolves the
// proc with LazyProc.Addr(), which PANICS rather than returning an error. So
// netmon.newOSMon killed the process during tsnet.Start():
//
//	panic: winapi error #120
//	  winipcfg.notifyUnicastIPAddressChange
//	  winipcfg.RegisterUnicastAddressChangeCallback
//	  tailscale.com/net/netmon.newOSMon   netmon_windows.go:69
//
// The fix is not to stub the notifications out but to reuse the polling
// monitor tailscale already ships for platforms with nothing to subscribe to
// (netmon/polling.go, used by netmon_polling.go and as the fallback in
// netmon_linux.go / netmon_freebsd.go). It re-reads state every 10 s, which on
// a single-homed 98 box is exactly right, and its state comes from
// net.Interfaces() -- which this Go fork now implements for Win9x (fork#25,
// docs/15). Without that, polling would have nothing to poll.

//go:build windows

package netmon

import "golang.org/x/sys/windows"

// unspecifiedMessage satisfies the osMon message type for the polling monitor.
// Every other platform defines it in its own netmon_*.go; Windows had none
// because it never used the polling monitor until now.
type unspecifiedMessage struct{}

func (unspecifiedMessage) ignore() bool { return false }

// win9xNoWinHTTP reports whether winhttp.dll is usable. It is entirely absent
// on Windows 9x (measured NODLL in the T26 matrix, docs/11), and its procs
// resolve via LazyProc.Addr(), which panics -- observed in-guest 2026-12-06 via
// getPACWindows -> WinHttpDetectAutoProxyConfigUrl (panic winapi error #120).
//
// Note: buildfeatures.HasUseProxy is TRUE in a default build, because
// feature_useproxy_enabled.go is tagged `!ts_omit_useproxy`. Proxy support is
// on unless explicitly opted out; the file names do not tell you the default.
var win9xNoWinHTTP = windows.NewLazySystemDLL("winhttp.dll").
	NewProc("WinHttpOpen").Find() != nil

// win9xNoNotifyAPIs reports whether this OS lacks the NT network-change
// notification APIs, i.e. whether we are on Win9x (or anything older than
// XP, which also lacks them).
//
// A single capability check is used for every legacy path in this package
// rather than probing each API separately: GetAdaptersAddresses and the
// Notify* change APIs arrived together in XP, and GetAdaptersAddresses is the
// one we already gate on elsewhere (the Go fork's interface_windows.go).
// Find() is used rather than Addr() because Addr() panics on a missing export.
func win9xNoNotifyAPIs() bool {
	return windows.NewLazySystemDLL("iphlpapi.dll").
		NewProc("GetAdaptersAddresses").Find() != nil
}
