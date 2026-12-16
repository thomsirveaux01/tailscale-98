// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

// Non-Windows counterpart of trayapi9x.go: the ts98 tray only exists on
// Win9x, so the endpoint is a no-op everywhere else.

import (
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/logger"
)

func ts98TrayAPI(logf logger.Logf, lb *ipnlocal.LocalBackend) {}

// No tray API, no port to guard: never a second-daemon case off-9x.
func ts98AnotherDaemon() bool { return false }