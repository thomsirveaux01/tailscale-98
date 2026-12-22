// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// tun9x.go — go98-patch: --tun=ts98, the driver-backed data path.
//
// The engine's Tun is any tun.Device (wgengine wraps it with tstun.Wrap,
// userspace.go), so our NDIS miniport device — net/ts98tun, moved here from
// the ts98 repo so this command can consume it — plugs in exactly where the
// tsnet-era client put it. Same device, same driver contract (build tag,
// MTU 1400, GET_MAC), same failure philosophy as cmd/ts98: if the device
// cannot open, tailscaled fails loudly rather than running a node that looks
// connected and carries nothing.
//
// What is deliberately NOT configured, and why:
//
//   - No router.New: 98 has no route-metric registry, the tailnet is on-link
//     through the /10 mask already on the adapter (the ts98 setup writes it),
//     and there is nothing for an OS router to do here.
//   - No dns.NewOSConfigurator: DNS for the guest comes from SLiRP as usual;
//     the tunnel carries the tailnet's direct-IP traffic, which is the
//     acceptance bar (a game connecting peer-to-peer by tailnet IP).
//   - onlyNetstack stays false: ordinary traffic keeps using the OS stack
//     (SLiRP default route); only the engine's tunnel I/O touches the device.
//
// ts98Pump reproduces the load-bearing half of the tsnet-era tunPump
// (cmd/ts98): Windows 98 emits no IPv4 frame to a peer it has no MAC for, and
// 98 expires ARP entries, so the driver's canned mode-12 injection must be
// refreshed for every peer for the lifetime of the node. It also hands the
// device our own address (the device answers ARP for us only once it knows
// it) and prints the tunnel counters — on this guest a log line is the only
// instrument, and a quietly-dropping tunnel must show it in a number.

import (
	"fmt"
	"net/netip"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/ts98tun"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine"
)

// ts98Dev is the device this process opened for --tun=ts98, or nil. Set once
// by ts98TunEngine before the engine starts; read by ts98Pump. A package
// variable rather than a tsd subsystem because tsd.System.Tun is typed to
// *tstun.Wrapper and this device is a plain tun.Device until wgengine wraps
// it internally.
var ts98Dev *ts98tun.Device

// ts98TunEngine is the --tun=ts98 branch of tryEngine: open the device, hand
// it to the engine, and build it. Returns onlyNetstack=false (this is the
// TUN-shaped path) or an error that stops the daemon.
func ts98TunEngine(logf logger.Logf, sys *tsd.System, conf *wgengine.Config) (bool, error) {
	dev, err := ts98tun.Open(ts98tun.Config{
		DevicePath: ts98tun.DefaultDevicePath,
		MTU:        ts98tun.DefaultMTU,
		Logf:       logf,
	})
	if err != nil {
		return false, fmt.Errorf("ts98tun.Open: %w -- the ts98 miniport driver is not " +
			"installed or loaded; refusing to start a node that would look connected " +
			"while carrying no traffic", err)
	}
	ts98Dev = dev
	conf.Tun = dev
	e, err := wgengine.NewUserspaceEngine(logf, *conf)
	if err != nil {
		ts98Dev = nil
		return false, fmt.Errorf("wgengine.NewUserspaceEngine: %w", err)
	}
	sys.Set(e)
	return false, nil
}

// ts98Pump runs forever once the backend exists. 5 s is the tsnet-era
// interval, kept: cheap enough to idle on one 300 MHz core, fast enough that
// a peer that just joined is reachable almost at once.
func ts98Pump(logf logger.Logf, lb *ipnlocal.LocalBackend) {
	const minARP = 60 * time.Second
	const diagEvery = 5 * time.Minute
	var lastDiag time.Time
	for range time.Tick(5 * time.Second) {
		if ts98ChildrenStopped() {
			return /* g98#109: shutdown in progress — stop spawning */
		}
		if ts98Dev == nil {
			return
		}
		ts98ExitRouteTick(lb, logf)   /* g98#80: throttled to 30 s inside */
		ts98NTAdapterIPTick(lb, logf) /* g98#110: NT adapter follows the node IP */
		st := lb.Status()
		if st == nil {
			continue
		}
		if st.Self != nil {
			for _, a := range st.Self.TailscaleIPs {
				if a.Is4() {
					ts98Dev.SetOurIPv4(a)
					break
				}
			}
		}
		var peers []netip.Addr
		for _, p := range st.Peer {
			if p == nil {
				continue
			}
			for _, a := range p.TailscaleIPs {
				if a.Is4() {
					peers = append(peers, a)
				}
			}
		}
		if n, serr := ts98Dev.SyncPeers(peers, minARP); n > 0 || serr != nil {
			logf("ts98: peers=%d arp-injected=%d err=%v", len(peers), n, serr)
		}
		if time.Since(lastDiag) >= diagEvery {
			lastDiag = time.Now()
			if d := ts98Dev.Diag(); d != "" {
				logf("ts98 diag: %s", d)
			}
		}
	}
}

