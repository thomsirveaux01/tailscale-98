// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package clientupdate

import "tailscale.com/util/winutil/winenv"

// selfUpdateSupportedOnOS reports whether this Windows family can run the
// self-update mechanism at all.
//
// go98-patch: no. Win9x has no service control manager, no MSI self-replacement
// flow, and the project pin is a standing human directive (v1.106.4, no
// nightlies) — an update attempt could not complete even if it started.
// Reporting "not supported" here makes feature.CanAutoUpdate() false on 9x,
// which switches off, at their single gate: adopting the tailnet's auto-update
// default (ipnlocal.onTailnetDefaultAutoUpdate), validating persisted
// AutoUpdate.Apply prefs (ipnlocal.checkAutoUpdatePrefsLocked / the load-time
// clear in profiles.go), and advertising AllowsUpdate to the control plane.
// Measured on the Win98 guest before this guard: prefs carried AutoUpdate.Apply=true
// and the node's health surfaced "update ... available" prompts it must never
// act on.
func selfUpdateSupportedOnOS() bool {
	return !winenv.IsWin9x()
}