// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package ipnlocal

import "tailscale.com/ipn"

// profileAutoStartKey — non-Windows counterpart of
// profiles_startkey_windows.go. Only "windows" ever selected a different key.
func profileAutoStartKey(goos string) ipn.StateKey {
	return ipn.CurrentProfileStateKey
}