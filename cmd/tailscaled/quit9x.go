// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// quit9x.go — go98-patch: answer the session-end query so a reboot never
// hangs on this process.
//
// WHY. A console program on 9x gets no CTRL_SHUTDOWN_EVENT (KB 130717) — the
// only channel is WM_QUERYENDSESSION to a top-level window — so a daemon that
// does not listen is the "this program is not responding / you must quit this
// program" dialog chain every restart of this project has produced. quit98
// (internal/quit98, moved here from the ts98 repo, MIT) installs the hidden
// window, answers TRUE immediately so no other process's shutdown is held up,
// and exits the daemon within a grace period whether or not cleanup finishes.
//
// The daemon has no polite "goodbye" to send (there is no offline ping on the
// wire; the control plane learns we are gone by absence), so OnQuit only
// logs. Exit code 0: measured — a 9x DOS box closes on the PIF flag, not the
// code (internal/quit98's watchdog comment).

import (
	"time"

	"tailscale.com/internal/quit98"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/logger"
)

// ts98QuitListen starts the end-session listener for the life of the process.
func ts98QuitListen(logf logger.Logf, lb *ipnlocal.LocalBackend) {
	a := quit98.Start(quit98.Options{
		Name:  "ts98d",
		Note:  func(s string) { logf("%s", s) },
		Grace: 3 * time.Second,
	})
	logf("%s", a.Status())
}