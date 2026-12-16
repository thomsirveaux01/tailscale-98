// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// trayapi9x.go — go98-patch: the status/lifecycle endpoint for the ts98 tray.
//
// WHY THIS EXISTS. The tsnet-era client served a small JSON status API on
// 127.0.0.1:41112 (ts98/internal/tsapi) and the tray agent reads exactly that
// schema. The daemon's real LocalAPI lives elsewhere (loopback TCP 41200 on
// 9x) and speaks the ipn/gRPC surface, which a C tray cannot consume. Rather
// than add a bridge process, the daemon serves the SAME schema itself here,
// built from the same *ipnstate.Status the pump already reads, in the same
// field order and JSON shape the tsnet-era producer used (the tray's parser is
// a byte-window scanner — the shape is load-bearing, not incidental).
//
// The wire format is reproduced field-for-field from ts98/internal/tsapi:
//
//	GET  /status    -> the status JSON (self/peers/ips/backendState/...)
//	POST /up        -> WantRunning=true   (tray "Connect", daemon already up)
//	POST /down      -> WantRunning=false  (tray "Disconnect"; the daemon
//	                    KEEPS RUNNING — human ruling: Disconnect is the node
//	                    going offline, Exit is the process going away)
//	POST /shutdown  -> answer, then exit the process 0.5 s later (tray Exit;
//	                    same grace as the tsnet-era handler, so a console
//	                    window the tray spawned disappears on its own)
//	POST /exitnode?ip=<addr>
//	              -> select that peer as the exit node (g98#80)
//	POST /exitnode      -> clear the selection (both mask fields set to zero)
//	              The tray's "Exit node" flyout posts here; the OS default
//	              route is reconciled daemon-side by exitroute9x.go.
//
// It binds only when the node is driver-backed (--tun=ts98), the configuration
// the tray exists for, and a bind failure is logged, never fatal: the node
// must not die because a status port is taken.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"tailscale.com/feature/taildrop"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

// trayAPIAddr is the tsnet-era address, kept so the tray needed no change to
// its endpoint. 9x's real LocalAPI is on 41200, so nothing collides.
const trayAPIAddr = "127.0.0.1:41112"

// trayPeer and trayStatus mirror ts98/internal/tsapi exactly — field names,
// field ORDER, and which fields omit when empty. The tray scans for "self",
// then "online":true within 300 bytes, then "ips":[" and "dnsName":" after
// that, and treats a document without "peers" as incomplete. Do not "tidy"
// this struct without re-reading the tray's poll_status.
type trayPeer struct {
	HostName string   `json:"hostName"`
	DNSName  string   `json:"dnsName"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	LastSeen string   `json:"lastSeen,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	// go98 (g98#69): exit-node flags for the GUI's node list and the tray's
	// exit-node flyout. omitempty keeps every ordinary peer's JSON byte-for-byte
	// identical, so the tray's byte-window scanner is untouched.
	ExitNode       bool `json:"exitNode,omitempty"`       // this peer IS the selected exit node
	ExitNodeOption bool `json:"exitNodeOption,omitempty"` // this peer offers exit-node service
}

type trayStatus struct {
	Version   string     `json:"version"`
	State     string     `json:"backendState"`
	HostName  string     `json:"hostName"`
	IPs       []string   `json:"ips"`
	UptimeSec int64      `json:"uptimeSec"`
	AuthURL   string     `json:"authUrl,omitempty"`
	Self      trayPeer   `json:"self"`
	Peers     []trayPeer `json:"peers"`
}

// trayPeerOf is cmd/ts98's peerOf: TailscaleIPs, NOT Addrs (Addrs are
// endpoint AddrPorts — reading them as IPs produced a wrong answer once,
// docs/17 §8).
func trayPeerOf(p *ipnstate.PeerStatus) trayPeer {
	out := trayPeer{}
	if p == nil {
		return out
	}
	out.HostName = p.HostName
	out.DNSName = p.DNSName
	out.OS = p.OS
	out.Online = p.Online
	for _, a := range p.TailscaleIPs {
		out.IPs = append(out.IPs, a.String())
	}
	if !p.LastSeen.IsZero() {
		out.LastSeen = p.LastSeen.Format(time.RFC3339)
	}
	if p.Tags != nil {
		for _, t := range p.Tags.All() {
			out.Tags = append(out.Tags, t)
		}
	}
	out.ExitNode = p.ExitNode
	out.ExitNodeOption = p.ExitNodeOption
	return out
}

func trayStatusOf(lb *ipnlocal.LocalBackend, started time.Time) trayStatus {
	s := trayStatus{State: "Starting", UptimeSec: int64(time.Since(started).Seconds())}
	st := lb.Status()
	if st == nil {
		return s
	}
	s.Version = st.Version
	s.State = st.BackendState
	s.AuthURL = st.AuthURL
	for _, a := range st.TailscaleIPs {
		s.IPs = append(s.IPs, a.String())
	}
	if st.Self != nil {
		s.Self = trayPeerOf(st.Self)
		s.HostName = s.Self.HostName
	}
	for _, p := range st.Peer {
		s.Peers = append(s.Peers, trayPeerOf(p))
	}
	sort.Slice(s.Peers, func(i, j int) bool {
		return strings.ToLower(s.Peers[i].HostName) < strings.ToLower(s.Peers[j].HostName)
	})
	return s
}

// traySettings is the /settings wire shape (g98#84).
type traySettings struct {
	RecvFiles   bool   `json:"recvFiles"`
	TaildropDir string `json:"taildropDir"`
}

func traySettingsOf() traySettings {
	return traySettings{RecvFiles: taildrop.RecvAllowed9x(), TaildropDir: taildrop.RecvDir9x()}
}

// ts98TrayWant sets WantRunning, the daemon-side equivalent of
// `tailscale up`/`tailscale down` (both of which go through EditPrefs).
func ts98TrayWant(lb *ipnlocal.LocalBackend, on bool) error {
	_, err := lb.EditPrefs(&ipn.MaskedPrefs{
		Prefs:          ipn.Prefs{WantRunning: on},
		WantRunningSet: true,
	})
	return err
}

// ts98AnotherDaemon is the daemon's single-instance guard. The tray has its
// own mutex, but nothing stopped a SECOND TS98.EXE (a stale launch script, a
// manual run) from starting beside the first and fighting over TS98D.LOG —
// the sharing-violation (#32) era of blinded logs. Port 41112 is ours: if it
// answers, a daemon already owns it, so exit before opening tun or touching
// anything else. A 1 s dial timeout keeps a dead port from delaying startup.
func ts98AnotherDaemon() bool {
	c, err := net.DialTimeout("tcp", trayAPIAddr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// ts98TrayAPI serves the tray endpoint forever. Called as a goroutine from
// the --tun=ts98 path; a listen failure is logged and returned, not fatal.
func ts98TrayAPI(logf logger.Logf, lb *ipnlocal.LocalBackend) {
	started := time.Now()
	mux := http.NewServeMux()

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(trayStatusOf(lb, started))
	})
	// go98 (g98#71): /nodes — the GUI's node list, as a FLAT line protocol.
	// The /status JSON schema is load-bearing for the tray's byte-window
	// scanner; the C GUI gets something it can parse with strtok instead:
	// one line per node, tab-separated:
	//   tag \t name \t ip \t online \t lastSeen \t exitOpt \t exitSel \t os \t user
	// tag is "self" or "peer"; online is true/false; lastSeen is RFC3339 or
	// "-"; the exit flags are true/false; user is the OWNER's display name
	// (fallback: login name, then user-<id>) so the GUI can group by user
	// like the real Tailscale app. Plain text, one Write.
	mux.HandleFunc("/nodes", func(w http.ResponseWriter, r *http.Request) {
		st := lb.Status()
		w.Header().Set("Content-Type", "text/plain")
		if st == nil {
			w.Write([]byte("self\t-\t-\tfalse\t-\tfalse\tfalse\t-\t-\n"))
			return
		}
		userName := func(id tailcfg.UserID) string {
			if u, ok := lb.UserProfile(id); ok {
				if dn := u.DisplayName(); dn != "" {
					return dn
				}
				if ln := u.LoginName(); ln != "" {
					return ln
				}
			}
			return fmt.Sprintf("user-%d", uint64(id))
		}
		var b strings.Builder
		add := func(tag string, p *ipnstate.PeerStatus) {
			name, ip, os := "-", "-", "-"
			seen, on, eo, es := "-", false, false, false
			user := "-"
			if p != nil {
				if p.HostName != "" {
					name = p.HostName
				}
				if len(p.TailscaleIPs) > 0 {
					ip = p.TailscaleIPs[0].String()
				}
				if p.OS != "" {
					os = p.OS
				}
				if !p.LastSeen.IsZero() {
					seen = p.LastSeen.Format(time.RFC3339)
				}
				on = p.Online
				eo = p.ExitNodeOption
				es = p.ExitNode
				user = userName(p.UserID)
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%t\t%s\t%t\t%t\t%s\t%s\n",
				tag, name, ip, on, seen, eo, es, os, user)
		}
		add("self", st.Self)
		for _, p := range st.Peer {
			add("peer", p)
		}
		w.Write([]byte(b.String()))
	})

	mux.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		if err := ts98TrayWant(lb, true); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte("up"))
	})
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		if err := ts98TrayWant(lb, false); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte("down"))
	})
	// go98 (g98#80): /exitnode — the tray flyout's selection channel.
	// Same EditPrefs surface the real LocalAPI uses: SetExitNodeIP validates
	// the address against the current netmap (it must exist and offer exit
	// service), and a request with no ip sets both exit fields to zero, which
	// clears the selection. MaskedPrefs{ExitNodeIDSet,ExitNodeIPSet} with
	// zero values IS the clear (ipn/prefs.go ClearExitNode semantics).
	mux.HandleFunc("/exitnode", func(w http.ResponseWriter, r *http.Request) {
		mp := &ipn.MaskedPrefs{ExitNodeIDSet: true, ExitNodeIPSet: true}
		if ipStr := r.URL.Query().Get("ip"); ipStr != "" {
			var p ipn.Prefs
			if err := p.SetExitNodeIP(ipStr, lb.Status()); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mp.Prefs.ExitNodeIP = p.ExitNodeIP
		}
		if _, err := lb.EditPrefs(mp); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write([]byte("exitnode ok"))
	})

	// go98 (g98#84): /settings — the app's Settings tab. GET returns the
	// effective settings; PUT (JSON, any subset of fields) persists and applies
	// them. The receive switch takes effect immediately; the folder applies at
	// the next node start (SetDirectFileRoot is a start-time knob upstream).
	mux.HandleFunc("/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(traySettingsOf())
		case "PUT":
			var in struct {
				RecvFiles   *bool   `json:"recvFiles"`
				TaildropDir *string `json:"taildropDir"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if in.RecvFiles != nil {
				if !taildrop.SetRecvAllowed9x(*in.RecvFiles) {
					http.Error(w, "settings key not writable", http.StatusInternalServerError)
					return
				}
				logf("ts98 settings: recvFiles=%t (persisted)", *in.RecvFiles)
			}
			if in.TaildropDir != nil && *in.TaildropDir != "" {
				if taildrop.SetRecvDir9x(*in.TaildropDir) {
					logf("ts98 settings: taildropDir=%q (applies at next node start)", *in.TaildropDir)
				} else {
					http.Error(w, "settings key not writable", http.StatusInternalServerError)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(traySettingsOf())
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// go98 (g98#91): /accounts — the GUI's Accounts tab. The upstream machinery
	// the multi-account GUIs are built on, read straight off LocalBackend:
	//   GET  /accounts           line protocol (like /nodes: the C GUI parses
	//                            it with strtok, not a JSON scanner):
	//                              state <BackendState> <haveNodeKey>
	//                              acct  <id> <display> <email> <tailnet> <cur|-> <name>
	//   POST /switchaccount?id=  lb.SwitchProfile — the backend restarts on the
	//                            target profile internally (resetForProfileChange).
	//   POST /logout             lb.Logout for the CURRENT profile; the node then
	//                            sits in NeedsLogin and re-auths via the setup flow.
	// "Adding" an account is deliberately NOT here yet: completing a login with a
	// different identity overwrites the current profile in stock tailscaled (the
	// upstream TODO at corp#28014 says so); a proper Add-Account needs a small
	// fork patch first.
	mux.HandleFunc("/accounts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var b strings.Builder
		state, haveKey := "NoState", false
		if st := lb.Status(); st != nil {
			state, haveKey = st.BackendState, st.HaveNodeKey
		}
		fmt.Fprintf(&b, "state\t%s\t%t\n", state, haveKey)
		cur := lb.CurrentProfile()
		for _, lp := range lb.ListProfiles() {
			up := lp.UserProfile()
			disp := up.DisplayName()
			if disp == "" {
				disp = up.LoginName()
			}
			curMark := "-"
			if lp.ID() == cur.ID() {
				curMark = "+"
			}
			name := lp.Name()
			if name == "" {
				name = up.LoginName()
			}
			// MagicDNSName ("ringtail-godzilla.ts.net"-style) is the friendlier
			// tailnet label; a personal tailnet's DomainName IS the account
			// email, which would just duplicate the email column (measured
			// 2026-12-16 via t98api get /accounts).
			np := lp.NetworkProfile()
			tailnet := np.MagicDNSName
			if tailnet == "" {
				tailnet = np.DomainName
			}
			fmt.Fprintf(&b, "acct\t%s\t%s\t%s\t%s\t%s\t%s\n",
				lp.ID(), disp, up.LoginName(), tailnet, curMark, name)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(b.String()))
	})

	mux.HandleFunc("/switchaccount", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "" {
			http.Error(w, "missing id", http.StatusBadRequest)
			return
		}
		if err := lb.SwitchProfile(ipn.ProfileID(id)); err != nil {
			logf("ts98 accounts: switch to %s failed: %v", id, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logf("ts98 accounts: switched to profile %s", id)
		w.Write([]byte("switched"))
	})

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := lb.Logout(context.Background(), ipnauth.Self); err != nil {
			logf("ts98 accounts: logout failed: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		logf("ts98 accounts: logged out")
		w.Write([]byte("logged out"))
	})

	// go98 (g98#87): /ping?ip=x.x.x.x — the GUI's Ping button. Backed by
	// LocalBackend.Ping(PingPeerAPI), the same machinery as the macOS app's
	// "Ping device": one authenticated HEAD round trip to the peer's peerapi.
	// Raw ICMP from the guest cannot work — the tailnet stack is gvisor
	// netstack, which does not process echo for raw sockets (measured on
	// ts98-dev 2026-12-15: 0 of 4 even to a node that answers pings from
	// everywhere else, and 0 of 4 to our own IP). Synchronous by design: the
	// caller (the GUI) runs this on its own thread.
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		ipStr := r.URL.Query().Get("ip")
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			http.Error(w, "bad ip", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		logf("ts98 ping: %s", ipStr)
		/* go98 (g98#87): lb.Ping must NOT be trusted to honor ctx — a ping to
		 * this node's OWN IP dials its own peerapi over the netstack tun path,
		 * and that dial can block past the deadline (guest-measured 2026-12-15:
		 * a self-ping never returned, while a ping to a live peer answered in
		 * ~3 s). Run it on a goroutine and answer on ctx expiry ourselves, so
		 * the GUI always gets a response inside the 8 s window. */
		type pingRes struct {
			pr  *ipnstate.PingResult
			err error
		}
		res := make(chan pingRes, 1)
		go func() {
			pr2, err2 := lb.Ping(ctx, addr, tailcfg.PingPeerAPI, 0)
			res <- pingRes{pr2, err2}
		}()
		var pr *ipnstate.PingResult
		select {
		case out := <-res:
			pr, err = out.pr, out.err
		case <-ctx.Done():
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"err": "ping timed out"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"err": err.Error()})
			return
		}
		respBody := map[string]any{
			"latencyMs": int(pr.LatencySeconds * 1000 + 0.5),
			"node":      pr.NodeName,
			"err":       pr.Err,
		}
		logf("ts98 ping reply: %+v", respBody)
		json.NewEncoder(w).Encode(respBody)
	})

	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("shutting down"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Same 500 ms grace as the tsnet-era handler: let the response reach
		// the tray before the process goes away.
		go func() {
			time.Sleep(500 * time.Millisecond)
			os.Exit(0)
		}()
	})

	ln, err := net.Listen("tcp", trayAPIAddr)
	if err != nil {
		logf("ts98 tray API: listen %s: %v — the tray will see the node as not running", trayAPIAddr, err)
		return
	}
	logf("ts98 tray API listening on %s", trayAPIAddr)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	srv.Serve(ln)
}
