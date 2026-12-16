// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// logfile9x.go — go98-patch: the daemon's log must not die with its console.
//
// WHY. The tray spawns the daemon with its console HIDDEN, so every log line —
// including the Taildrop receive errors that are the only evidence of a failed
// transfer — used to go to a window nobody can see. When a send failed in the
// field there was nothing to read: the diagnosis had to be reconstructed from
// the receive directory's breadcrumbs instead.
//
// The fix tees everything the standard log package emits into
// the install Logs dir's TS98D.LOG through uplog (the CLI's proven writer: open/seek/write/
// close per line, CRLF, in-place size cap, host-readable at all times because
// nobody holds the file). The console half is untouched, so a manual console
// run still shows everything it always did.
//
// A file-side failure is NEVER silent: the first failure, every 100th after,
// and at most one note every 60 s go to the console AND to TS98DQUIT.LOG. The
// console half stops being readable once the daemon ships console-less (GUI
// subsystem), so the quit log is the failure sink that always exists. A
// swallowed append error once made the file look "stuck at startup lines" while
// the daemon logged happily, and nothing on either side said why. The 60 s
// re-note exists because count-only throttling (#1, #100) can hide a persistent
// failure for hours on an idle daemon — measured 2026-12-15: a stuck file
// handle muted every diag line for 20+ minutes with only the #1 note visible.

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"tailscale.com/internal/uplog"
)

// ts98LogFile is where the daemon's persistent log lives. Every TS98 log goes
// in the install directory's Logs subfolder (g98#99; the app moved to
// C:\Program Files\TS98 on human order 2026-12-16), next to the app's own
// log and the quit log.
const (
	ts98LogDir  = `C:\Program Files\TS98\Logs`
	ts98LogFile = `C:\Program Files\TS98\Logs\TS98D.LOG`
)

// teeWriter sends each log record to the original sink AND, minus its trailing
// newline, to the file. The log package makes one Write call per record, so
// one Write is one line.
type teeWriter struct{ orig io.Writer }

var (
	logfileAppendFails atomic.Int64
	// lastFailNoteAt is unix-nano of the last note written, for the 60 s re-note.
	lastFailNoteAt atomic.Int64
)

func (t teeWriter) Write(p []byte) (int, error) {
	n, err := t.orig.Write(p)
	if s := strings.TrimRight(string(p), "\r\n"); s != "" {
		if aerr := uplog.Append(s); aerr != nil {
			fails := logfileAppendFails.Add(1)
			now := time.Now().UnixNano()
			last := lastFailNoteAt.Swap(now)
			if fails == 1 || fails%100 == 0 || now-last >= int64(time.Minute) {
				msg := fmt.Sprintf("ts98d: LOGFILE APPEND FAILED (#%d): %v", fails, aerr)
				fmt.Fprintln(t.orig, msg)
				// second sink: the quit log is always readable, even with no console
				ts98QuitNote(func(string, ...any) {}, msg)
			}
		}
	}
	return n, err
}

// ts98LogFileTee turns on the file side. Called once, early, from main, so
// even flag-parsing complaints land in the file.
//
// It is also called AGAIN after logpolicy setup: logpolicy.New() replaces the
// process log output with logtail's logger (logpolicy.go, log.SetOutput),
// which would silently discard this tee — that is exactly why runtime lines
// used to vanish from TS98D.LOG while startup lines landed. The second call
// wraps whatever output is current then (logtail's), keeping logtail's own
// sink intact and adding the file back. Idempotent: a no-op when the current
// output is already our tee.
func ts98LogFileTee() {
	if w := log.Writer(); w != nil {
		if _, ok := w.(teeWriter); ok {
			return
		}
	}
	fresh := uplog.Dest() == ""
	if fresh {
		os.MkdirAll(ts98LogDir, 0o777) // harmless if it exists
		if err := uplog.SetDest(ts98LogFile); err != nil {
			log.Printf("ts98d: logfile disabled (%v)", err)
			return
		}
	}
	log.SetOutput(teeWriter{orig: log.Writer()})
	// Distinct lines per install: the file used to show "logfile open" twice
	// for one boot, which read like a log-tee bug in the field.
	if fresh {
		log.Printf("ts98d: logfile %s open", ts98LogFile)
	} else {
		log.Printf("ts98d: logfile tee re-attached after logpolicy setup")
	}
}