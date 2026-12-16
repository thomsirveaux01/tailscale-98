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
// in place would otherwise record our IP as the physical gateway). Two further
// fallbacks cover the stale-swap restart (measured 2026-12-16): the most-used
// non-tunnel next hop in the active table — the carve-out signature a swap
// leaves behind when its /32s outlive the daemon — then any non-tunnel
// "Default Gateway" value in `ipconfig /all`. If none is found the pump stays
// inert and logs once.
//
// DNS under the swap, measured 2026-12-15 (ts98-dev): name resolution keeps
// working while the tunnel owns the default route, because the SLiRP resolver
// (10.0.2.3) sits on the physical adapter's own subnet and the on-link subnet
// route outranks the default route — queries never enter the tunnel. The
// control-plane IP is additionally carved out, and a ping to it during a swap
// confirmed the direct path (guest-verified: 1/1 reply while swapped). The
// exit path was confirmed in the same window (ping 8.8.8.8 3/3 TTL=118 via
// the exit). Per-adapter DNS on 98 remains unmeasured (to-do X1).

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/logger"
)

// ts98Exec is exec.Command with the child's console window suppressed. TS98.EXE
// is GUI-subsystem (no console of its own), so on 98 every console child
// otherwise gets a fresh DOS box — the "ROUTE" flash storm reported 2026-12-15
// (one startup burst of ~105, then one per tick while swapped). HideWindow
// rides STARTF_USESHOWWINDOW/SW_HIDE through the Go-98 fork's 9x spawn path.
func ts98Exec(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd
}

type exitRoute struct {
	physGW    netip.Addr // captured physical gateway; valid once havePhys
	havePhys  bool
	lastCheck time.Time
	applied   netip.Addr // last gateway we applied as the default (inert until set)
	inert     bool       // captured physical gateway never found: log once, retry

	// Safety gate (g98#80): a swap that points the default route at our
	// adapter collapses the node's own control connection within seconds on
	// 9x — there is no policy routing to exempt the node's transport (the
	// loop is measured: self-disco packets, dead handshakes, 2026-12-15).
	// So a swap is treated as a PROBE: if control dies while we are swapped,
	// restore immediately and back off from re-probing; a swap that survives
	// long enough to be considered working resets the backoff.
	appliedAt   time.Time // when applied became ourIP
	lastFail    time.Time // when the last probe collapsed
	lastVerify  time.Time // last route-table drift check
	fails       int       // consecutive collapsed probes
	wasSelected bool      // last tick's exit-selected state; an unset->set
	// transition is a fresh user choice and clears the backoff

	// Carve-outs (g98#81): /32 routes via physGW keeping the node's own
	// infrastructure off the tunnel while the default route is swapped — the
	// 9x form of the transport exemption every upstream platform does with
	// packet marks or socket binds (docs/17 §5.6). carved tracks what we
	// installed; dnsCache memoizes infrastructure hostname lookups.
	carved   map[netip.Addr]bool
	dnsCache map[string]dnsCacheEnt
}

type dnsCacheEnt struct {
	ips []netip.Addr
	exp time.Time
}

var ts98ExitRoute exitRoute

// routePrintGws runs `route print` and returns the persistent-default and
// active-default gateways, whichever the output provides.
func routePrintGws() (persistent, active netip.Addr, err error) {
	out, err := ts98Exec("route.exe", "print").Output()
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

// ipconfigGateway runs `ipconfig /all` and returns the first "Default
// Gateway" value that is not inside the tunnel range. This is a last-resort
// physical-gateway source, used when the route table itself points at our own
// tailnet IP. 98's ipconfig prints one "Default Gateway" line per adapter
// with a value only where the NetTrans DefaultGateway is set — and our own
// adapter can carry our tailnet IP there (measured 2026-12-16 on ts98-dev:
// the ts98 adapter listed 100.111.213.41 as its gateway, so first-non-empty
// is NOT necessarily physical), which is why the tunnel-range check happens
// per-line here rather than once on the result. Known caveat: multi-adapter
// lineups are the parked netconf-identity problem (to-do X2) — same class,
// not worse.
func ipconfigGateway() (netip.Addr, error) {
	// The exit status is deliberately ignored: 9x tools return nonzero for
	// reasons that do not invalidate the output (measured 2026-12-15: the
	// daemon's ipconfig /all exited 1 yet the BAT-captured output was fine —
	// and Output() hands back the bytes alongside the exit error anyway).
	out, _ := ts98Exec("ipconfig.exe", "/all").Output()
	for _, line := range strings.Split(string(out), "\n") {
		i := strings.Index(line, "Default Gateway")
		if i < 0 {
			continue
		}
		rest := strings.TrimSpace(line[i+len("Default Gateway"):])
		rest = strings.TrimLeft(rest, ".: ")
		for _, f := range strings.Fields(rest) {
			if gw, perr := netip.ParseAddr(f); perr == nil && gw.Is4() &&
				!gw.IsUnspecified() && !isTailnetIP(gw) {
				return gw, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no physical Default Gateway value in ipconfig /all")
}

// routeScanGW scans the active table for the most-used next hop that could be
// the physical gateway: not the tunnel range, not loopback/unspecified, and
// not an on-link row (98 prints on-link routes with Gateway == Interface).
// This is the stale-swap signature: a restart onto a swapped default still
// carries the swap's carve-outs — /32s pinned to the physical gateway — and
// they name it even when the default itself points at the tunnel (measured
// 2026-12-16: on ts98-dev the ~30 infrastructure /32s via 10.0.2.2 were the
// only visible source of the physical gateway; ipconfig showed none).
func routeScanGW() netip.Addr {
	out, err := ts98Exec("route.exe", "print").Output()
	if err != nil {
		return netip.Addr{}
	}
	counts := map[string]int{}
	inActive := false
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.Contains(line, "Persistent Routes:"):
			inActive = false
			continue
		case strings.Contains(line, "Active Routes:"):
			inActive = true
			continue
		}
		if !inActive {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		gw, gerr := netip.ParseAddr(f[2])
		if gerr != nil || !gw.Is4() || gw.IsUnspecified() || gw.IsLoopback() ||
			isTailnetIP(gw) || f[2] == f[3] {
			continue
		}
		counts[f[2]]++
	}
	best, bestN := netip.Addr{}, 0
	for s, n := range counts {
		if n <= bestN {
			continue
		}
		if a, perr := netip.ParseAddr(s); perr == nil {
			best, bestN = a, n
		}
	}
	return best
}

// isTailnetIP: 100.64.0.0/10 is the carrier-grade NAT range Tailscale draws
// tailnet addresses from — no physical gateway lives inside it, which makes
// this a source-independent test for "that address is the tunnel, not the
// wire" (stronger than comparing against ourIP, which is unknown at startup).
var tailnetPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isTailnetIP(a netip.Addr) bool {
	return a.IsValid() && tailnetPrefix.Contains(a)
}

// routeSetDefault swaps the default route to gw. The delete is expected to
// fail when no default route exists (a 98 route.exe prints its error);
// that is not treated as fatal — the add is what matters. Success is judged
// by the exit status alone: the human-verified manual sequence (2026-12-15)
// did not record route.exe's success text, and a strict text check would
// turn a working apply into a 30 s retry loop.
func routeSetDefault(gw netip.Addr) error {
	if delOut, err := ts98Exec("route.exe", "delete", "0.0.0.0").CombinedOutput(); err != nil {
		_ = delOut // "not found" on a machine with no default route: fine
	}
	_, err := ts98Exec("route.exe", "add", "0.0.0.0", "mask", "0.0.0.0", gw.String()).CombinedOutput()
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
		// Candidate order: persistent default, active default, then the
		// CONFIGURED ipconfig gateway as last resort. Every candidate must
		// survive isTailnetIP: a physical gateway is never inside 100.64.0.0/10,
		// and comparing against ourIP alone is not enough — ourIP is unknown in
		// the first seconds after start (measured 2026-12-15: the capture took
		// our own tailnet IP as the "physical" gateway in that window and
		// "restored" the loop forever).
		gw, src := netip.Addr{}, ""
		for _, cand := range []struct {
			addr netip.Addr
			src  string
		}{{p, "persistent default"}, {a, "active default"}} {
			if cand.addr.IsValid() && !isTailnetIP(cand.addr) {
				gw, src = cand.addr, cand.src
				break
			}
		}
		if !gw.IsValid() {
			if g := routeScanGW(); g.IsValid() {
				gw, src = g, "route scan"
			}
		}
		if !gw.IsValid() {
			if g, err := ipconfigGateway(); err == nil && g.IsValid() {
				gw, src = g, "ipconfig /all"
			}
		}
		if !gw.IsValid() {
			if !ts98ExitRoute.inert {
				ts98ExitRoute.inert = true
				logf("ts98 exit-route: no physical gateway discoverable (default=%v) — retrying", a)
			}
			return
		}
		ts98ExitRoute.physGW = gw
		ts98ExitRoute.havePhys = true
		ts98ExitRoute.inert = false
		logf("ts98 exit-route: physical gateway captured: %s (from %s)", gw, src)
		if src == "route scan" {
			// The scan means we restarted onto a live stale swap: adopt the
			// orphaned carve-outs so the first non-swapping tick clears them
			// (and a later swap re-adopts instead of duplicating).
			ts98ExitRoute.carved = routeHosts(gw)
		}
		return
	}

	swapped := ts98ExitRoute.applied.IsValid() && ts98ExitRoute.applied != ts98ExitRoute.physGW
	online := st.Self != nil && st.Self.Online

	// Collapse detection: swapped for long enough to have had control, and
	// control is gone -> the probe failed. Restore now, back off. The 60 s
	// grace keeps a slow startup (or a DERP-only reconnect) from being
	// mistaken for a collapse.
	if swapped && !online && time.Since(ts98ExitRoute.appliedAt) > time.Minute {
		ts98ExitRoute.fails++
		ts98ExitRoute.lastFail = time.Now()
		logf("ts98 exit-route: node offline %ds after the swap — restoring %s "+
			"(probe %d, backing off %s)",
			int(time.Since(ts98ExitRoute.appliedAt).Seconds()),
			ts98ExitRoute.physGW, ts98ExitRoute.fails, ts98ExitRoute.backoff())
		ts98Apply(ts98ExitRoute.physGW, logf)
		return
	}
	// Drift verification: the applied model is process-local memory; anything
	// else that moves the route (a manual route command, a DHCP renewal) would
	// otherwise be invisible until the next want!=applied transition. Every 2
	// minutes, compare the table against what we believe is in place and
	// re-apply on mismatch. (Only when something is applied at all.)
	if ts98ExitRoute.applied.IsValid() &&
		time.Since(ts98ExitRoute.lastVerify) >= verifyEvery {
		ts98ExitRoute.lastVerify = time.Now()
		if _, a, err := routePrintGws(); err == nil && a.IsValid() && a != ts98ExitRoute.applied {
			logf("ts98 exit-route: route drifted to %s (believed %s) — re-applying",
				a, ts98ExitRoute.applied)
			ts98Apply(ts98ExitRoute.applied, logf)
		}
	}

	// A swap that survives is a success: forget the failures.
	if swapped && online && time.Since(ts98ExitRoute.appliedAt) >= surviveReset {
		if ts98ExitRoute.fails > 0 {
			logf("ts98 exit-route: swap survived %s — exit routing looks healthy, backoff reset", surviveReset)
		}
		ts98ExitRoute.fails = 0
	}

	// "An exit node is selected" is ExitNodeID OR ExitNodeIP: the IP form is
	// what the tray posts, but ipnlocal resolves it to the node's StableNodeID
	// in the saved profile (measured 2026-12-15: prefs show exit=<ID>, IP zero),
	// and a CLI-selected exit lands as the ID directly. Checking only the IP
	// field missed both.
	selected := lb.Prefs().ExitNodeID() != "" || lb.Prefs().ExitNodeIP().IsValid()
	if selected && !ts98ExitRoute.wasSelected {
		// A fresh user choice probes immediately, backoff be damned.
		ts98ExitRoute.fails = 0
		ts98ExitRoute.lastFail = time.Time{}
	}
	ts98ExitRoute.wasSelected = selected

	want := ts98ExitRoute.physGW
	swapping := st.BackendState == "Running" && ourIP.IsValid() && selected &&
		time.Since(ts98ExitRoute.lastFail) >= ts98ExitRoute.backoff()
	if swapping {
		// Carve-outs go in BEFORE the flip: while the default still points at
		// the physical gateway nothing loops, so this installs the exemptions
		// without racing the collapse they exist to prevent. (g98#81)
		ts98ExitRoute.carveSync(ts98ExitRoute.desiredCarves(lb, st, logf), logf)
		want = ourIP
	} else if len(ts98ExitRoute.carved) > 0 {
		ts98ExitRoute.carveClear(logf)
	}
	ts98Apply(want, logf)
}

const carveDNSCache = 10 * time.Minute

// resolveIPs4 caches IPv4 lookups (including failures) for carveDNSCache so a
// 30 s tick does not hammer DNS. The system resolver is reached over the
// physical adapter's on-link subnet, so this works even while the tunnel owns
// the default route.
func (e *exitRoute) resolveIPs4(host string, logf logger.Logf) []netip.Addr {
	if ent, ok := e.dnsCache[host]; ok && time.Now().Before(ent.exp) {
		return ent.ips
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var ips []netip.Addr
	if addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil {
		for _, ip := range addrs {
			if a, ok := netip.AddrFromSlice(ip); ok && a.Is4() {
				ips = append(ips, a)
			}
		}
	} else {
		logf("ts98 exit-route: resolve %s: %v", host, err)
	}
	if e.dnsCache == nil {
		e.dnsCache = map[string]dnsCacheEnt{}
	}
	e.dnsCache[host] = dnsCacheEnt{ips: ips, exp: time.Now().Add(carveDNSCache)}
	return ips
}

// desiredCarves is the set of IPs the node's own traffic must bypass while the
// default route is at our adapter: peers' current WireGuard endpoints, every
// DERP relay (IPv4 literal or resolved hostname), and the control plane. Tailnet-
// range addresses are never carved — that traffic is supposed to ride the tunnel.
func (e *exitRoute) desiredCarves(lb *ipnlocal.LocalBackend, st *ipnstate.Status, logf logger.Logf) map[netip.Addr]bool {
	set := make(map[netip.Addr]bool)
	add := func(a netip.Addr) {
		if a.IsValid() && a.Is4() && !isTailnetIP(a) {
			set[a] = true
		}
	}
	for _, ps := range st.Peer {
		if ps == nil || ps.CurAddr == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(ps.CurAddr); err == nil {
			add(ap.Addr())
		}
	}
	if dm := lb.DERPMap(); dm != nil {
		for _, region := range dm.Regions {
			if region == nil {
				continue
			}
			for _, n := range region.Nodes {
				if n == nil {
					continue
				}
				switch {
				case n.IPv4 != "" && n.IPv4 != "none":
					if a, err := netip.ParseAddr(n.IPv4); err == nil {
						add(a)
					}
				case n.HostName != "":
					for _, a := range e.resolveIPs4(n.HostName, logf) {
						add(a)
					}
				}
			}
		}
	}
	// The control-plane URL lives in prefs (set at first Start, no policy
	// overrides in our deployments) — reading it here keeps local.go unpatched.
	controlURL := lb.Prefs().ControlURL()
	if controlURL == "" {
		controlURL = ipn.DefaultControlURL
	}
	if u, err := url.Parse(controlURL); err == nil && u.Hostname() != "" {
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			add(a)
		} else {
			for _, a := range e.resolveIPs4(u.Hostname(), logf) {
				add(a)
			}
		}
	}
	return set
}

// routeHosts returns the /32 destinations in the active table whose gateway is
// gw — the carve-out signature; system /32s (own IP, broadcast) point at
// 127.0.0.1 or 0.0.0.0, never at a physical gateway.
func routeHosts(gw netip.Addr) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	gws := gw.String()
	rp, err := ts98Exec("route.exe", "print").Output()
	if err != nil {
		return out
	}
	section := 0
	for _, line := range strings.Split(string(rp), "\n") {
		switch {
		case strings.Contains(line, "Persistent Routes:"):
			section = 1
		case strings.Contains(line, "Active Routes:"):
			section = 2
		}
		if section != 2 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 || f[1] != "255.255.255.255" || f[2] != gws {
			continue
		}
		if a, perr := netip.ParseAddr(f[0]); perr == nil && a.Is4() {
			out[a] = true
		}
	}
	return out
}

func routeAddHost(ip, gw netip.Addr) error {
	_, err := ts98Exec("route.exe", "add", ip.String(), "mask", "255.255.255.255", gw.String()).CombinedOutput()
	return err
}

// routeDelHost deletes by destination alone; 98 accepts that for a /32
// (verified on ts98-dev 2026-12-15).
func routeDelHost(ip netip.Addr) error {
	_, err := ts98Exec("route.exe", "delete", ip.String()).CombinedOutput()
	return err
}

// carveSync makes the installed /32 carve-outs match desired: add what the
// table lacks, delete what the set dropped. Table-driven, so a /32 lost
// externally is re-added on the next tick while swapped.
func (e *exitRoute) carveSync(desired map[netip.Addr]bool, logf logger.Logf) {
	if e.carved == nil {
		e.carved = map[netip.Addr]bool{}
	}
	actual := routeHosts(e.physGW)
	added, removed := 0, 0
	for ip := range desired {
		if actual[ip] {
			e.carved[ip] = true // already present: adopt, do not re-add
			continue
		}
		if err := routeAddHost(ip, e.physGW); err != nil {
			logf("ts98 exit-route: carve add %s failed: %v", ip, err)
			continue
		}
		e.carved[ip] = true
		added++
	}
	for ip := range e.carved {
		if desired[ip] {
			continue
		}
		if actual[ip] {
			if err := routeDelHost(ip); err != nil {
				logf("ts98 exit-route: carve delete %s failed: %v", ip, err)
			}
		}
		delete(e.carved, ip)
		removed++
	}
	if added > 0 || removed > 0 {
		logf("ts98 exit-route: carve-outs +%d/-%d (total %d via %s)", added, removed, len(e.carved), e.physGW)
	}
}

// carveClear removes every installed carve-out — called when the default route
// goes back to the physical gateway so a clean table stays clean.
func (e *exitRoute) carveClear(logf logger.Logf) {
	n := 0
	for ip := range e.carved {
		if err := routeDelHost(ip); err == nil {
			n++
		}
		delete(e.carved, ip)
	}
	if n > 0 {
		logf("ts98 exit-route: carve-outs cleared (%d)", n)
	}
}

const (
	surviveReset = 10 * time.Minute
	verifyEvery  = 2 * time.Minute
)

// backoff is the wait before the next probe swap after a collapse: 5 minutes,
// doubling per failure to an hour cap. A fresh daemon (or a fresh selection —
// both arrive with fails==0) probes immediately.
func (e *exitRoute) backoff() time.Duration {
	if e.fails <= 0 {
		return 0
	}
	b := 5 * time.Minute
	for i := 1; i < e.fails && b < time.Hour; i++ {
		b *= 2
	}
	if b > time.Hour {
		b = time.Hour
	}
	return b
}

// ts98Apply reconciles the OS default route to want, spawning route.exe only
// on real drift. Extracted so the collapse path and the normal path share it.
func ts98Apply(want netip.Addr, logf logger.Logf) {
	if want == ts98ExitRoute.applied {
		return
	}
	// Verify before acting: something else may have moved the route.
	if _, a, err := routePrintGws(); err == nil && a.IsValid() {
		if a == want {
			ts98ExitRoute.applied = a
			if a != ts98ExitRoute.physGW {
				ts98ExitRoute.appliedAt = time.Now()
			}
			return
		}
	}
	if err := routeSetDefault(want); err != nil {
		logf("ts98 exit-route: route set to %s failed: %v", want, err)
		return
	}
	logf("ts98 exit-route: default route -> %s", want)
	ts98ExitRoute.applied = want
	if want != ts98ExitRoute.physGW {
		ts98ExitRoute.appliedAt = time.Now()
	} else {
		ts98ExitRoute.appliedAt = time.Time{}
	}
}