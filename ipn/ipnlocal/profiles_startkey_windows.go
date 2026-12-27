// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package ipnlocal

import (
	"tailscale.com/ipn"
	"tailscale.com/util/winutil/winenv"
)

// profileAutoStartKey returns the StateKey whose stored value names the login
// profile to load at startup.
//
// Upstream: on Windows the startup key is ServerModeStartKey, which is only
// written while prefs ForceDaemon (unattended mode) is set — so an attended
// Windows client reloads no profile across restarts.
//
// go98-patch: this fork runs tailscaled as the always-on client on Win9x.
// There is no multi-user model and our CLI never sets ForceDaemon, so reading
// ServerModeStartKey orphaned the saved profile on every restart (measured on
// the Win98 guest: node auths, the store gains a healthy profile plus
// _current-profile, the next boot reports NeedsLogin, and each new `up` mints
// a new node). 9x is single-user, so the key the code already maintains under
// CurrentProfileStateKey ("_current-profile", rewritten by
// setProfileAsUserDefault on every profile switch and reuse) is the correct
// startup key on 9x. NT keeps the upstream behavior.
func profileAutoStartKey(goos string) ipn.StateKey {
	if goos == "windows" && !winenv.IsWin9x() {
		// When tailscaled runs on Windows it is not typically run unattended.
		// So we can't use the profile mechanism to load the profile at startup.
		return ipn.ServerModeStartKey
	}
	return ipn.CurrentProfileStateKey
}