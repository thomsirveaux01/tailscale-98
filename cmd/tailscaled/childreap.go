// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// childreap.go — g98#109: child-process registry and coordinated shutdown.
//
// WHY. Measured failure 2026-12-21 (the Win98 guest, exit node active): shutting
// the machine down left a route.exe console alive — "This program is not
// responding", then "You must quit this program before you quit Windows".
// The exit-route pump spawns route.exe/ipconfig.exe/netsh children while a
// default-route swap is in effect; both daemon exit paths (the /shutdown
// HTTP handler and quit98's session-end listener) went straight to process
// exit without stopping the pump or waiting for in-flight children, so a
// child spawned in the final moments was orphaned into the shutdown
// sequence. route.exe is Microsoft's binary and cannot be taught to answer
// the session-end query, so the only compliant fix is to guarantee none of
// our children are still alive at that moment.
//
// The pump's spawns all flow through ts98Exec (exitroute9x.go), so the
// registry lives here and ts98Exec's returned command registers itself.
// Both exit paths call ts98ReapChildren before going down.

package main

import (
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/types/logger"
)

var (
	childMu  sync.Mutex
	childSet = map[*exec.Cmd]struct{}{}
	// pumpStop halts new spawns the instant shutdown starts; the pump checks
	// it on every tick, so no child is launched after the reaper begins.
	pumpStop int32
)

func childEnter(c *exec.Cmd) {
	childMu.Lock()
	childSet[c] = struct{}{}
	childMu.Unlock()
}

func childExit(c *exec.Cmd) {
	childMu.Lock()
	delete(childSet, c)
	childMu.Unlock()
}

// ts98ChildrenStop requests that the pump stop spawning.
func ts98ChildrenStop() { atomic.StoreInt32(&pumpStop, 1) }

// ts98ChildrenStopped is checked by the pump and the exit-route tick.
func ts98ChildrenStopped() bool { return atomic.LoadInt32(&pumpStop) != 0 }

// ts98ReapChildren stops the pump, waits up to wait for in-flight children
// to finish on their own (route print/add and ipconfig complete in
// milliseconds when healthy), then terminates any survivors. Every kill
// result is logged: os.Process.Kill rides the Go-98 fork's
// DuplicateHandle+TerminateProcess path, which is measured on NT but NOT
// yet on 9x — the log is how we learn whether a fallback is needed.
func ts98ReapChildren(logf logger.Logf, wait time.Duration) {
	ts98ChildrenStop()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		childMu.Lock()
		n := len(childSet)
		var kids []*exec.Cmd
		for c := range childSet {
			kids = append(kids, c)
		}
		childMu.Unlock()
		if n == 0 {
			logf("ts98 reap: all children finished before the deadline")
			return
		}
		select {
		case <-tick.C:
			// still waiting; loop re-reads the set
		case <-deadline.C:
			for _, c := range kids {
				if c.Process == nil {
					continue // not started yet; nothing to kill
				}
				if err := c.Process.Kill(); err != nil {
					logf("ts98 reap: kill pid %d failed: %v", c.Process.Pid, err)
				} else {
					logf("ts98 reap: terminated lingering child pid %d", c.Process.Pid)
				}
			}
			return
		}
	}
}