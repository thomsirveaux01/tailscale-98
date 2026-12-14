// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

// Non-Windows counterparts of tun9x.go. The ts98 miniport exists only on
// Win9x; elsewhere the flag must fail loudly rather than silently.

import (
	"errors"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine"
)

func ts98TunEngine(logf logger.Logf, sys *tsd.System, conf *wgengine.Config) (bool, error) {
	return false, errors.New("--tun=ts98 is only available on Windows (Win9x) builds")
}

func ts98Pump(logf logger.Logf, lb *ipnlocal.LocalBackend) {}