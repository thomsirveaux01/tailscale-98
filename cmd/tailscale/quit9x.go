// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// quit9x.go — go98-patch: session-end listener for the CLI, same policy as
// cmd/tailscaled/quit9x.go. The human's standing rule (2026-12-14): every
// shipped EXE that can be alive with a console must answer WM_QUERYENDSESSION,
// or a reboot hangs on the "not responding" chain. The CLI is short-lived in
// interactive use but NOT when T98SETUP fires `up` fire-and-forget and the
// human reboots while the login is still pending — then this process is the
// one blocking the machine.

import (
	"tailscale.com/internal/quit98"
)

func ts98QuitListen() {
	quit98.Start(quit98.Options{Name: "t98cli"})
}