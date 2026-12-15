// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// exitroute9x.go — go98-patch (g98#80): keep the OS default route in step
// with the exit-node preference.
//
// WHY. "The node is truly on the tailnet" with an exit node selected means
// the machine's default route must point AT OUR ADAPTER, so ordinary traffic
// enters the tunnel and rides to the exit node (guest-verified 2026-12-15:
// ping 8.8.8.8 3/3 TTL=118 with the default route swapped by hand). And when
// the selection is cleared — or the node goes offline — the default route
// must go back to the physical gateway or the machine's internet is
// blackholed. On 98 there is no daemon-friendly persistence for either: the
// default gateway is a per-NetTrans registry value applied at bind time only,
// so the pump reconciles at runtime instead — every 30 s it compares the
// desired gateway with `route print` and applies delete+add on drift
// (98's route.exe has no `change`; delete+add is the verified sequence).
//
// Desired gateway:
//   - OUR tailnet IPv4 when the node is Running and prefs select an exit
//     node. Our own IP works as the next hop because the miniport answers
//     ARP for any unicast (g98#78), and it is stable across exit-node
//     changes — swapping exits never touches the route.
//   - the physical gateway otherwise, INCLUDING while the node is Stopped:
//     tray "Disconnect" must not take the machine's internet with it.
//
// Physical-gateway capture: `route print`'s "Persistent Routes:" section
// lists the 0.0.0.0 persistent default — that is how the 98 GUI stores the
// NetTrans DefaultGateway — so it survives our runtime edits and is the
// preferred source. Fallback: the "Active Routes:" default, but ONLY while it
// does not point at our own IP (a daemon restart with a swapped route still
// in place would otherwise record our IP as the physical gateway). If
// neither is found the pump stays inert and logs once.
//
// Known limitation, recorded not chased: SLiRP's resolver (10.0.2.3) is
// reached via the default route, so while the tunnel owns the default route,
// plain name resolution rides the tunnel to the exit node and fails unless
// the tailnet provides DNS. Direct-IP traffic — the project's acceptance
// bar — is unaffected. Per-adapter DNS on 98 is unmeasured (to-do X1).

import (
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/logger"
)

type exitRoute struct {
	physGW    netip.Addr // captured physical gateway; valid once havePhys
	havePhys  bool
	lastCheck time.Time
	applied   netip.Addr // last gateway we applied as the default (inert until set)
	inert     bool       // captured physical gateway never found: log once, retry
}

var ts98ExitRoute exitRoute

// routePrintGws runs `route print` and returns the persistent-default and
// active-default gateways, whichever the output provides.
func routePrintGws() (persistent, active netip.Addr, err error) {
	out, err := exec.Command("route.exe", "print").Output()
	if err != nil {
		return persistent, active, err
	}
	section := 0 // 0 = neither, 1 = Persistent Routes, 2 = Active Routes
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.Contains(line, "Persistent Routes:"):
			section = 1
			continue
		case strings.Contains(line, "Active Routes:"):
			section = 2
			continue
		}
		f := strings.Fields(line)
		if section == 0 || len(f) < 3 {
			continue
		}
		if f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
			continue
		}
		gw, perr := netip.ParseAddr(f[2])
		if perr != nil || !gw.Is4() {
			continue
		}
		if section == 1 && !persistent.IsValid() {
			persistent = gw
		}
		if section == 2 && !active.IsValid() {
			active = gw
		}
		if persistent.IsValid() && active.IsValid() {
			break
		}
	}
	return persistent, active, nil
}

// routeSetDefault swaps the default route to gw. The delete is expected to
// fail when no default route exists (a 98 route.exe prints its error);
// that is not treated as fatal — the add is what matters. Success is judged
// by the exit status alone: the human-verified manual sequence (2026-12-15)
// did not record route.exe's success text, and a strict text check would
// turn a working apply into a 30 s retry loop.
func routeSetDefault(gw netip.Addr) error {
	if delOut, err := exec.Command("route.exe", "delete", "0.0.0.0").CombinedOutput(); err != nil {
		_ = delOut // "not found" on a machine with no default route: fine
	}
	_, err := exec.Command("route.exe", "add", "0.0.0.0", "mask", "0.0.0.0", gw.String()).CombinedOutput()
	return err
}

// ts98ExitRouteTick is called from ts98Pump every 5 s and throttles itself
// to a 30 s reconciliation. It only spawns route.exe when the desired
// gateway is not the one we last applied, so an idle machine pays nothing.
func ts98ExitRouteTick(lb *ipnlocal.LocalBackend, logf logger.Logf) {
	const checkEvery = 30 * time.Second
	if time.Since(ts98ExitRoute.lastCheck) < checkEvery {
		return
	}
	ts98ExitRoute.lastCheck = time.Now()

	st := lb.Status()
	if st == nil {
		return
	}
	var ourIP netip.Addr
	if st.Self != nil {
		for _, a := range st.Self.TailscaleIPs {
			if a.Is4() {
				ourIP = a
				break
			}
		}
	}

	// Capture the physical gateway once, from the persistent default (or a
	// non-ours active default). Until then there is nothing to reconcile.
	if !ts98ExitRoute.havePhys {
		p, a, err := routePrintGws()
		if err != nil {
			if !ts98ExitRoute.inert {
				ts98ExitRoute.inert = true
				logf("ts98 exit-route: route print failed: %v — exit-node default-route management is inert", err)
			}
			return
		}
		gw := p
		if !gw.IsValid() && a.IsValid() && a != ourIP {
			gw = a
		}
		if !gw.IsValid() {
			return // no default route visible yet; retry next tick
		}
		ts98ExitRoute.physGW = gw
		ts98ExitRoute.havePhys = true
		ts98ExitRoute.inert = false
		logf("ts98 exit-route: physical gateway captured: %s", gw)
		return
	}

	// "An exit node is selected" is ExitNodeID OR ExitNodeIP: the IP form is
	// what the tray posts, but ipnlocal resolves it to the node's StableNodeID
	// in the saved profile (measured 2026-12-15: prefs show exit=<ID>, IP zero),
	// and a CLI-selected exit lands as the ID directly. Checking only the IP
	// field missed both.
	want := ts98ExitRoute.physGW
	if st.BackendState == "Running" && ourIP.IsValid() &&
		(lb.Prefs().ExitNodeID() != "" || lb.Prefs().ExitNodeIP().IsValid()) {
		want = ourIP
	}
	if want == ts98ExitRoute.applied {
		return
	}
	// Verify before acting: something else may have moved the route.
	if _, a, err := routePrintGws(); err == nil && a.IsValid() {
		if a == want {
			ts98ExitRoute.applied = a
			return
		}
	}
	if err := routeSetDefault(want); err != nil {
		logf("ts98 exit-route: route set to %s failed: %v", want, err)
		return
	}
	logf("ts98 exit-route: default route -> %s", want)
	ts98ExitRoute.applied = want
}