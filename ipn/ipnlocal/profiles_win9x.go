//go:build windows

package ipnlocal

// go98-patch: Win9x has no desktop-session extension, so
// BackgroundProfileResolvers is empty there — and an empty resolver list
// makes the "best profile" resolution land on the EMPTY profile, which
// disconnects Tailscale whenever a LocalAPI client disconnects. Measured on
// the Win98 guest: a single T98CLI invocation stopped a Running node
// ("client disconnected (): disconnecting Tailscale"), and the follow-up
// `up` hit a NeedsLogin backend and regenerated the node key. The tray never
// hit it because it polls our own 41112 API, not the LocalAPI — which is why
// the gap stayed hidden through the whole tsnet-era-to-tailscaled transition.
//
// 9x is single-user: there is exactly one profile to fall back to, the
// current one, so the resolver returns it unconditionally.

import (
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/util/winutil/winenv"
)

func registerWin9xBackgroundProfile(b *LocalBackend) {
	if !winenv.IsWin9x() {
		return
	}
	b.extHost.Hooks().BackgroundProfileResolvers.Add(
		func(profiles ipnext.ProfileStore) ipn.LoginProfileView {
			return profiles.CurrentProfile()
		})
}