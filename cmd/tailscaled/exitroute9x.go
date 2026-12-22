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
	"tailscale.com/util/winutil/winenv"
)

// ts98IsNT: the exit-route pump's route.exe handling differs by platform
// family, and so does the adapter-IP mechanism (netconf registry on 9x,
// netsh on NT). winenv.IsWin9x is the measured discriminator (GetTickCount64
// probe, docs/11 T26) — resolved once, not per tick.
var ts98IsNT = !winenv.IsWin9x()

// ts98AdapterMask matches t98setup's adapterMask on 9x: the whole tailnet
// on-link through the adapter, no gateway of its own.
const ts98AdapterMask = "255.192.0.0"

// ts98NTAdapterDesc is the prefix of the DeviceDesc ts98min-w2k.inf installs
// ("ts98 Virtual Network Adapter (NT)").
const ts98NTAdapterDesc = "ts98 Virtual Network Adapter"

// ts98Exec is exec.Command with the child's console window suppressed. TS98.EXE
// is GUI-subsystem (no console of its own), so on 98 every console child
// otherwise gets a fresh DOS box — the "ROUTE" flash storm reported 2026-12-15
// (one startup burst of ~105, then one per tick while swapped). HideWindow
// rides STARTF_USESHOWWINDOW/SW_HIDE through the Go-98 fork's 9x spawn path.
func ts98Exec(name string, args ...string) *ts98Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return &ts98Cmd{cmd}
}

// ts98Cmd is exec.Cmd registered with the shutdown reaper (childreap.go,
// g98#109): the child is in the registry for the whole run, so a session
// end can stop the pump and terminate anything still in flight before the
// daemon exits. Method names match exec.Cmd so every call site is unchanged.
type ts98Cmd struct{ *exec.Cmd }

func (c *ts98Cmd) Output() ([]byte, error) {
	childEnter(c.Cmd)
	defer childExit(c.Cmd)
	return c.Cmd.Output()
}

func (c *ts98Cmd) CombinedOutput() ([]byte, error) {
	childEnter(c.Cmd)
	defer childExit(c.Cmd)
	return c.Cmd.CombinedOutput()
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
	// dnsSeen is the union of every DNS-resolved infrastructure address seen
	// this process lifetime. The control plane's DNS answers rotate which
	// subset of its address pool they return (measured 2026-12-21 on
	// win2k-ts98: three queries, three different 8-address subsets, 14
	// distinct addresses total), so a carve set that only holds the LATEST
	// resolution can never cover what the next dial picks. DNS-derived carves
	// are therefore cumulative: a stale /32 to retired infrastructure is
	// harmless, a missing one costs the login. Netmap-derived addresses
	// (peer endpoints) stay current-only — the netmap is authoritative.
	dnsSeen map[netip.Addr]bool

	// NT adapter-IP state (g98#104): the swap's gateway is our own tailnet
	// IP, which W2K's route.exe only accepts once the ts98 adapter actually
	// holds that address (off-link gateways are rejected, exit 176 — measured
	// 2026-12-20). ntEnsureAdapterIP puts it there with netsh; these fields
	// throttle the check and remember the last failure so the log stays quiet.
	ntCheckedIP netip.Addr
	ntCheckedAt time.Time
	ntErr       error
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
//
// NT gets its own sequence (g98#104): W2K's route.exe exit status does not
// mean what 98's does — measured 2026-12-20 on win2k-ts98, it exits 0 for an
// add it silently ignored, and it rejects an off-link gateway with exit 176
// AFTER a preceding delete has already removed the working default. So the
// 9x delete-then-add shape is destructive-if-the-add-fails there; see
// routeSetDefaultNT.
func routeSetDefault(gw netip.Addr) error {
	if ts98IsNT {
		return routeSetDefaultNT(gw)
	}
	if delOut, err := ts98Exec("route.exe", "delete", "0.0.0.0").CombinedOutput(); err != nil {
		_ = delOut // "not found" on a machine with no default route: fine
	}
	_, err := ts98Exec("route.exe", "add", "0.0.0.0", "mask", "0.0.0.0", gw.String()).CombinedOutput()
	return err
}

// ts98ClearDefaults removes every 0.0.0.0 route in the active table. W2K's
// `route add` for a destination that already has a default ADDS a second
// default instead of replacing it (measured 2026-12-20), so the swap has to
// clear the destination first — and route print only shows one default to
// the parser, hence the loop. Bounded at 4 to never spin.
func ts98ClearDefaults() {
	for i := 0; i < 4; i++ {
		_, a, err := routePrintGws()
		if err != nil || !a.IsValid() {
			return
		}
		ts98Exec("route.exe", "delete", "0.0.0.0", "mask", "0.0.0.0", a.String()).CombinedOutput()
	}
}

// routeSetDefaultNT replaces the default route with gw and never leaves the
// machine route-less: clear every default, add gw, VERIFY against route
// print (exit status is not trusted — see routeSetDefault), and if the add
// did not land, put the physical gateway back and report. The restore path
// only runs when gw is not physGW; a failed restore-target add just returns
// the error and the next drift check retries.
func routeSetDefaultNT(gw netip.Addr) error {
	ts98ClearDefaults()
	ts98Exec("route.exe", "add", "0.0.0.0", "mask", "0.0.0.0", gw.String()).CombinedOutput()
	if _, a, err := routePrintGws(); err == nil && a == gw {
		return nil
	}
	if gw == ts98ExitRoute.physGW {
		return fmt.Errorf("route print does not show a default via %s after add", gw)
	}
	ts98ClearDefaults()
	ts98Exec("route.exe", "add", "0.0.0.0", "mask", "0.0.0.0", ts98ExitRoute.physGW.String()).CombinedOutput()
	if _, a, err := routePrintGws(); err == nil && a == ts98ExitRoute.physGW {
		return fmt.Errorf("route to %s did not take; physical default %s restored", gw, ts98ExitRoute.physGW)
	}
	return fmt.Errorf("route to %s did not take and restoring %s failed", gw, ts98ExitRoute.physGW)
}

// ntAdapter is what `ipconfig /all` says about the ts98 adapter block.
type ntAdapter struct {
	name string     // the connection name from the section header
	ip   netip.Addr // the configured IP Address, if any
	dhcp bool
}

// ts98NTAdapter finds the ts98 adapter in `ipconfig /all` and reports its
// connection name and current configuration. NT's ipconfig prints the
// connection name in the section header ("Ethernet adapter Local Area
// Connection 2:" — unlike 98's, whose redirected output prints empty
// headers), and the Description line names our INF's DeviceDesc, so one
// parse yields the netsh target (measured 2026-12-20 on win2k-ts98).
func ts98NTAdapter() (ntAdapter, error) {
	out, _ := ts98Exec("ipconfig.exe", "/all").Output()
	var (
		cur    ntAdapter
		inTS98 bool
	)
	closeBlock := func() (ntAdapter, bool) {
		if inTS98 && cur.name != "" {
			return cur, true
		}
		return ntAdapter{}, false
	}
	for _, line := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasSuffix(t, ":") && strings.Contains(t, " adapter ") {
			if a, ok := closeBlock(); ok {
				return a, nil
			}
			cur = ntAdapter{name: strings.TrimSuffix(strings.TrimSpace(t[strings.Index(t, "adapter ")+len("adapter "):]), ":")}
			inTS98 = false
			continue
		}
		if !inTS98 {
			if strings.Contains(line, "Description") && strings.Contains(line, ts98NTAdapterDesc) {
				inTS98 = true
			}
			continue
		}
		// Label before the dot-leader, compared exactly: "Autoconfiguration
		// IP Address" must NOT match "IP Address" (that is the APIPA value).
		if dot := strings.Index(line, ". . ."); dot > 0 {
			label := strings.TrimSpace(line[:dot])
			rest := line[dot+len(". . ."):]
			colon := strings.Index(rest, ":")
			if colon < 0 {
				continue
			}
			val := strings.TrimSpace(rest[colon+1:])
			switch label {
			case "IP Address":
				for _, f := range strings.Fields(val) {
					if a, perr := netip.ParseAddr(f); perr == nil && a.Is4() {
						cur.ip = a
					}
				}
			case "DHCP Enabled":
				cur.dhcp = strings.EqualFold(val, "Yes")
			}
		}
	}
	if a, ok := closeBlock(); ok {
		return a, nil
	}
	return ntAdapter{}, fmt.Errorf("no ts98 adapter block in ipconfig /all")
}

// ntEnsureAdapterIP makes the ts98 adapter hold ourIP as a static address —
// the NT equivalent of 98's netconf write, except netsh applies it live
// (no reboot; verified 2026-12-20) and it doubles as the re-auth fresh-IP
// path (a stale address is replaced, not refused). Idempotent: a no-op when
// the adapter already holds exactly ourIP with DHCP off.
func (e *exitRoute) ntEnsureAdapterIP(ourIP netip.Addr, logf logger.Logf) error {
	ad, err := ts98NTAdapter()
	if err != nil {
		return err
	}
	if ad.ip == ourIP && !ad.dhcp {
		return nil
	}
	if out, err := ts98Exec("netsh.exe", "interface", "ip", "set", "address",
		`name="`+ad.name+`"`, "source=static", "addr="+ourIP.String(),
		"mask="+ts98AdapterMask).CombinedOutput(); err != nil {
		return fmt.Errorf("netsh set address on %q: %v (%s)", ad.name, err, strings.TrimSpace(string(out)))
	}
	// netsh reported success; confirm the stack actually took it before the
	// swap trusts the address as a gateway.
	for i := 0; i < 10; i++ {
		time.Sleep(500 * time.Millisecond)
		if ad2, err := ts98NTAdapter(); err == nil && ad2.ip == ourIP && !ad2.dhcp {
			logf("ts98 exit-route: NT adapter %q set to %s/%s", ad.name, ourIP, ts98AdapterMask)
			return nil
		}
	}
	return fmt.Errorf("netsh set address on %q did not put %s on the adapter", ad.name, ourIP)
}

// ntAdapterReady gates the swap on the adapter actually holding ourIP,
// checked at most once a minute (plus on any IP change or after a failure).
// Failing closed here is the point: swapping without the address lands no
// route at all (the g98#80 defect on W2K), while holding off only delays
// the exit selection.
func (e *exitRoute) ntAdapterReady(ourIP netip.Addr, logf logger.Logf) bool {
	if e.ntCheckedIP == ourIP && e.ntErr == nil && time.Since(e.ntCheckedAt) < time.Minute {
		return true
	}
	e.ntCheckedIP, e.ntCheckedAt = ourIP, time.Now()
	err := e.ntEnsureAdapterIP(ourIP, logf)
	if err != nil {
		if e.ntErr == nil || e.ntErr.Error() != err.Error() {
			logf("ts98 exit-route: NT adapter IP for %s not in place: %v -- holding the swap off", ourIP, err)
		}
		e.ntErr = err
		return false
	}
	if e.ntErr != nil {
		logf("ts98 exit-route: NT adapter IP %s in place -- swap may proceed", ourIP)
	}
	e.ntErr = nil
	return true
}

// ts98NTAdapterIPTick keeps the ts98 adapter holding the node's current
// tailnet IPv4 on NT, unconditionally. (ntAdapterReady above only guarantees
// the address ahead of an exit-route swap; with no exit node selected on W2K
// nothing else wrote it — on 9x that write is t98setup's netconf pass, which
// fails on NT by design.)
//
// WHY. Measured 2026-12-21 (win2k-ts98, after a state-wipe re-auth): the new
// node identity got a new address while the adapter still held the previous
// session's static IP. W2K's conflict detection then fired — "IP address
// conflict" system dialog — because a live tailnet peer answered for the
// address the adapter was still claiming, and the VM's own NetBIOS
// broadcasts from the stale address rode the tunnel as if from that peer.
// The tick makes the NT adapter follow the node, the NT equivalent of the
// 9x install-time netconf write. ntEnsureAdapterIP is idempotent, so overlap
// with the swap's readiness check converges on the same address harmlessly.
var (
	ntIPCheckedAt time.Time
	ntIPLastErr   string
)

func ts98NTAdapterIPTick(lb *ipnlocal.LocalBackend, logf logger.Logf) {
	if !ts98IsNT {
		return // 9x: t98setup/netconf owns this write
	}
	const checkEvery = 60 * time.Second
	if time.Since(ntIPCheckedAt) < checkEvery {
		return
	}
	ntIPCheckedAt = time.Now()

	st := lb.Status()
	if st == nil || st.Self == nil {
		return
	}
	var ourIP netip.Addr
	for _, a := range st.Self.TailscaleIPs {
		if a.Is4() {
			ourIP = a
			break
		}
	}
	if !ourIP.IsValid() {
		return
	}
	ad, err := ts98NTAdapter()
	if err != nil {
		return // adapter not found/unreadable; the swap's readiness check logs its own error
	}
	if ad.ip == ourIP && !ad.dhcp {
		return // the normal case, every minute, silently
	}
	logf("ts98 nt-adapter: %q holds %v (dhcp=%v), node IP is %v -- writing", ad.name, ad.ip, ad.dhcp, ourIP)
	if err := ts98ExitRoute.ntEnsureAdapterIP(ourIP, logf); err != nil {
		if msg := err.Error(); msg != ntIPLastErr {
			ntIPLastErr = msg
			logf("ts98 nt-adapter: IP write failed: %v", err)
		}
	} else {
		ntIPLastErr = ""
	}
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
				logf("ts98 exit-route: route print failed: %v -- exit-node default-route management is inert", err)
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
				logf("ts98 exit-route: no physical gateway discoverable (default=%v) -- retrying", a)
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
		logf("ts98 exit-route: node offline %ds after the swap -- restoring %s "+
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
		if _, a, err := routePrintGws(); err == nil {
			switch {
			case !a.IsValid():
				// A missing default is drift too (g98#104): the old check
				// skipped invalid gateways, which is exactly the state a
				// failed swap or a manual delete leaves behind — the one
				// state that must never persist.
				logf("ts98 exit-route: default route missing (believed %s) -- re-applying",
					ts98ExitRoute.applied)
				ts98ApplyMissing(ts98ExitRoute.applied, logf)
			case a != ts98ExitRoute.applied:
				logf("ts98 exit-route: route drifted to %s (believed %s) -- re-applying",
					a, ts98ExitRoute.applied)
				ts98Apply(ts98ExitRoute.applied, logf)
			}
		}
	}

	// A swap that survives is a success: forget the failures.
	if swapped && online && time.Since(ts98ExitRoute.appliedAt) >= surviveReset {
		if ts98ExitRoute.fails > 0 {
			logf("ts98 exit-route: swap survived %s -- exit routing looks healthy, backoff reset", surviveReset)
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
	if swapping && ts98IsNT && !ts98ExitRoute.ntAdapterReady(ourIP, logf) {
		// The adapter does not hold ourIP yet, so the swap's gateway would be
		// off-link and W2K would reject it (exit 176). Hold; want stays
		// physGW and the carve-outs below stay clear.
		swapping = false
	}
	if swapping {
		// Carve-outs go in BEFORE the flip: while the default still points at
		// the physical gateway nothing loops, so this installs the exemptions
		// without racing the collapse they exist to prevent. (g98#81)
		// forceDNS when offline: a swapped node that has lost control is often
		// a carve gap, not a dead exit — re-resolve so the carve set catches
		// the DNS rotation before the collapse detector judges the probe.
		ts98ExitRoute.carveSync(ts98ExitRoute.desiredCarves(lb, st, !online, logf), logf)
		want = ourIP
	} else if len(ts98ExitRoute.carved) > 0 {
		ts98ExitRoute.carveClear(logf)
	}
	ts98Apply(want, logf)
}

const carveDNSCache = 2 * time.Minute

// resolveIPs4 caches IPv4 lookups (including failures) for carveDNSCache so a
// 30 s tick does not hammer DNS. The system resolver is reached over the
// physical adapter's on-link subnet, so this works even while the tunnel owns
// the default route.
//
// force bypasses the cache read (the fresh answer is still cached). It exists
// because the control plane's DNS answers ROTATE: measured 2026-12-20 on
// win2k-ts98, controlplane.tailscale.com returned a different subset of its
// 192.200.0.x pool across queries, and a carve set built from one cached
// resolution missed the addresses a later dial picked — with the default
// route swapped, those dials rode into the tunnel and the node lost its login
// ("fetch control key ... context deadline exceeded"). Callers force a
// resolution whenever the node is offline while swapped: that state is the
// only one where a carve gap is fatal, so it is the only one that pays for
// the extra lookups.
func (e *exitRoute) resolveIPs4(host string, force bool, logf logger.Logf) []netip.Addr {
	if !force {
		if ent, ok := e.dnsCache[host]; ok && time.Now().Before(ent.exp) {
			return ent.ips
		}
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
// forceDNS re-resolves every hostname instead of serving the cache — see
// resolveIPs4 for why a cached answer can be a stale subset.
func (e *exitRoute) desiredCarves(lb *ipnlocal.LocalBackend, st *ipnstate.Status, forceDNS bool, logf logger.Logf) map[netip.Addr]bool {
	set := make(map[netip.Addr]bool)
	add := func(a netip.Addr) {
		if a.IsValid() && a.Is4() && !isTailnetIP(a) {
			set[a] = true
		}
	}
	// addDNS: like add, but the address also joins dnsSeen and everything
	// dnsSeen has ever held joins the desired set (cumulative carve, see the
	// field comment).
	addDNS := func(a netip.Addr) {
		if a.IsValid() && a.Is4() && !isTailnetIP(a) {
			if e.dnsSeen == nil {
				e.dnsSeen = map[netip.Addr]bool{}
			}
			e.dnsSeen[a] = true
			set[a] = true
		}
	}
	for a := range e.dnsSeen {
		set[a] = true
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
					for _, a := range e.resolveIPs4(n.HostName, forceDNS, logf) {
						addDNS(a)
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
			for _, a := range e.resolveIPs4(u.Hostname(), forceDNS, logf) {
				addDNS(a)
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

// ts98ApplyMissing forces the route in when the table shows NO default at
// all — the state ts98Apply cannot repair, because its first line returns
// early when want == applied and its verify step skips an invalid gateway.
// Called only from the drift check, which has just measured the table.
func ts98ApplyMissing(want netip.Addr, logf logger.Logf) {
	if err := routeSetDefault(want); err != nil {
		logf("ts98 exit-route: re-applying %s failed: %v", want, err)
		return
	}
	logf("ts98 exit-route: default route -> %s (restored)", want)
	ts98ExitRoute.applied = want
	if want != ts98ExitRoute.physGW {
		ts98ExitRoute.appliedAt = time.Now()
	} else {
		ts98ExitRoute.appliedAt = time.Time{}
	}
}