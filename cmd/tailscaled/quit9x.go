// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// quit9x.go -- go98-patch: answer the session-end query so a reboot never
// hangs on this process.
//
// A 9x console program gets no CTRL_SHUTDOWN_EVENT (KB 130717); quit98's
// hidden window answers WM_QUERYENDSESSION TRUE immediately and exits within
// a grace period whether or not cleanup finishes. The daemon has no goodbye
// to send (the control plane learns by absence), so OnQuit only logs; exit
// code 0 because a 9x DOS box closes on the PIF flag, not the code.
//
// OBSERVABILITY (g98#55): the console is usually hidden, so every line also
// goes to Logs\TS98DQUIT.LOG (open-write-close per line; no O_APPEND on 9x).
// After the first field failure (2026-12-14: two nodes hit the "must quit"
// dialog) there was no way to tell whether the window was ever created --
// that is what this log answers.
// rules.md §10), single writer, append-by-seek.

import (
	"fmt"
	"os"
	"time"

	"tailscale.com/internal/quit98"
	"tailscale.com/internal/win32"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/logger"
)

// Every TS98 log lives in the install directory's Logs subfolder (g98#99;
// the app moved to C:\Program Files\TS98 on human order 2026-12-16).
const ts98QuitLogPath = `C:\Program Files\TS98\Logs\TS98DQUIT.LOG`

func ts98QuitNote(logf logger.Logf, line string) {
	logf("%s", line)
	os.MkdirAll(ts98LogDir, 0o777) // harmless if it exists
	f, err := os.OpenFile(ts98QuitLogPath, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return
	}
	f.Seek(0, 2) // seek-to-end append; O_APPEND is rejected on 9x
	f.WriteString(line + "\r\n")
	f.Close()
}

// ts98QuitListen starts the end-session listener for the life of the process.
func ts98QuitListen(logf logger.Logf, lb *ipnlocal.LocalBackend) {
	// Trace answers the one question the field logs cannot: when a reboot hangs,
	// did USER deliver the end-session query to this window at all, or did it
	// arrive and go unanswered? The hidden window is otherwise idle, so the
	// per-message lines are near-zero noise.
	a := quit98.Start(quit98.Options{
		Name:  "ts98d",
		Note:  func(s string) { ts98QuitNote(logf, s) },
		Trace: func(m win32.MSG) {
			ts98QuitNote(logf, fmt.Sprintf("quit98: msg=0x%x hwnd=%#x wp=%#x", m.Message, uint(m.HWND), uint(m.WParam)))
		},
		// g98#109: before the process goes, stop the exit-route pump and
		// clear any in-flight route/ipconfig child — an orphaned route.exe
		// console is the "you must quit this program" chain on shutdown
		// (measured on the Win98 guest with an exit node selected). 2.5 s fits
		// inside the 3 s grace below.
		OnQuit: func() { ts98ReapChildren(logf, 2500*time.Millisecond) },
		Grace:  3 * time.Second,
	})
	ts98QuitNote(logf, a.Status())
}