// Copyright Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package main

// trayapi9x.go -- go98-patch: the status/lifecycle endpoint for the ts98
// tray. The daemon serves the tsnet-era tsapi schema itself -- same
// *ipnstate.Status, same field order and JSON shape, because the tray's
// parser is a byte-window scanner and the shape is load-bearing -- instead
// of adding a bridge to the real LocalAPI (loopback TCP 41200 on 9x,
// ipn/gRPC, which a C tray cannot consume):
//
//	GET  /status    status JSON (self/peers/ips/backendState/...)
//	POST /up        WantRunning=true
//	POST /down      WantRunning=false; daemon KEEPS RUNNING (human ruling:
//	                Disconnect is the node offline, Exit is the process gone)
//	POST /shutdown  answer, then exit 0.5 s later
//	POST /exitnode?ip=<addr>  select exit (g98#80); bare /exitnode clears
//
// Binds only under --tun=ts98; a bind failure is logged, never fatal -- the
// node must not die because a status port is taken.
// must not die because a status port is taken.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"tailscale.com/feature/taildrop"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// trayAPIAddr is the tsnet-era address, kept so the tray needed no change to
// its endpoint. 9x's real LocalAPI is on 41200, so nothing collides.
const trayAPIAddr = "127.0.0.1:41112"

// The state-directory account layout (g98#91b), shared with the tray's
// account manager: the default account keeps the original directory; extra
// accounts live in numbered subdirectories of ts98AcctRoot, and the tray's
// ACTIVE pointer file (ts98AcctRoot\ACTIVE) records which one a launch uses.
// Both moved under the install directory on human order 2026-12-16 (the app
// lives at C:\Program Files\TS98 now).
const (
	ts98DefaultStatedir = `C:\Program Files\TS98\TS98DSTATE`
	ts98AcctRoot        = `C:\Program Files\TS98\TS98ACCT`
)

// ts98CurToken is this daemon's account token: "DEFAULT" for the original
// state directory, otherwise the directory's base name ("01", "02", ...).
func ts98CurToken() string {
	d := args.statedir
	if d == "" {
		d = filepath.Dir(statePathOrDefault())
	}
	d = filepath.Clean(d)
	if strings.EqualFold(d, filepath.Clean(ts98DefaultStatedir)) {
		return "DEFAULT"
	}
	return filepath.Base(d)
}

// ts98AcctIdentity reads one account directory's tailscaled.state and pulls
// out the display name, login email, and MagicDNS tailnet label. Anything
// missing (fresh directory, no state yet, unparsable) answers "-".
func ts98AcctIdentity(dir string) (display, email, tailnet string) {
	display, email, tailnet = "-", "-", "-"
	bs, err := os.ReadFile(filepath.Join(dir, "tailscaled.state"))
	if err != nil || len(bs) == 0 {
		return
	}
	var outer map[string]string
	if json.Unmarshal(bs, &outer) != nil {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(outer["_profiles"])
	if err != nil {
		return
	}
	var profs map[string]struct {
		UserProfile struct {
			LoginName   string
			DisplayName string
		}
		NetworkProfile struct {
			MagicDNSName string
			DomainName   string
		}
	}
	if json.Unmarshal(raw, &profs) != nil {
		return
	}
	for _, p := range profs {
		if p.UserProfile.LoginName == "" && p.UserProfile.DisplayName == "" {
			continue
		}
		display = p.UserProfile.DisplayName
		if display == "" {
			display = p.UserProfile.LoginName
		}
		email = p.UserProfile.LoginName
		// MagicDNSName is the friendlier label; a personal tailnet's
			// DomainName IS the account email (measured 2026-12-16).
		tailnet = p.NetworkProfile.MagicDNSName
		if tailnet == "" {
			tailnet = p.NetworkProfile.DomainName
		}
		break
	}
	return
}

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

// trayPeerOf: TailscaleIPs, NOT Addrs (Addrs are endpoint AddrPorts --
// reading them as IPs gave a wrong answer once, docs/17 §8).
// ts98ExitSelStable (g98#106 follow-up): the selected-exit answer is pinned
// to the PREFS, not the raw PeerStatus.ExitNode, which measured flipping
// every few seconds around prefs transitions while prefs stayed stable
// (the Win98 guest 2026-12-18). Prefs cleared -> nobody selected; a naturally
// selected peer -> that peer (the latch updates); prefs set with none
// natural -> repeat the last natural one. Returns the peer's first
// Tailscale IP, or "".
// Returns the selected peer's first Tailscale IP, or "".
var (
	ts98ExitSelMu       sync.Mutex
	ts98ExitSelLatch    string
	ts98ExitSelClearHits int
)

func ts98ExitSelStable(lb *ipnlocal.LocalBackend, peers []*ipnstate.PeerStatus, logf logger.Logf) string {
	pr := lb.Prefs()
	prefSet := pr.ExitNodeID() != "" || pr.ExitNodeIP().IsValid()
	ts98ExitSelMu.Lock()
	defer ts98ExitSelMu.Unlock()
	out := ts98ExitSelLatch
	if !prefSet {
		/* Clear-side hysteresis: a prefs read was MEASURED dropping the exit
		 * fields for a single poll right after a transition (the Win98 guest
		 * 2026-12-18, one es=0 answer between two converged es=1 answers).
		 * One blip must not punch the latch; two consecutive cleared reads
		 * mean a real clear. The GUI's own overlay already shows the clear
		 * instantly on click, so holding the column a few seconds longer is
		 * invisible. */
		ts98ExitSelClearHits++
		if ts98ExitSelClearHits < 2 {
			return ts98ExitSelLatch
		}
		ts98ExitSelLatch = ""
		out = ""
	} else {
		ts98ExitSelClearHits = 0
		for _, p := range peers {
			if p != nil && p.ExitNode && len(p.TailscaleIPs) > 0 {
				ts98ExitSelLatch = p.TailscaleIPs[0].String()
				out = ts98ExitSelLatch
				break
			}
		}
	}
	return out
}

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

func trayStatusOf(lb *ipnlocal.LocalBackend, started time.Time, logf logger.Logf) trayStatus {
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
	// pin the selected-exit flag to the stabilized answer (g98#106 follow-up)
	selIP := ts98ExitSelStable(lb, stPeerSlice(st.Self, st.Peer), logf)
	for i := range s.Peers {
		s.Peers[i].ExitNode = selIP != "" && len(s.Peers[i].IPs) > 0 &&
			s.Peers[i].IPs[0] == selIP
	}
	sort.Slice(s.Peers, func(i, j int) bool {
		return strings.ToLower(s.Peers[i].HostName) < strings.ToLower(s.Peers[j].HostName)
	})
	return s
}

// stPeerSlice gathers the status peers (self included; self can never be
// the selected exit, so including it only costs one comparison) for
// ts98ExitSelStable.
func stPeerSlice(self *ipnstate.PeerStatus, peer map[key.NodePublic]*ipnstate.PeerStatus) []*ipnstate.PeerStatus {
	out := make([]*ipnstate.PeerStatus, 0, len(peer)+1)
	if self != nil {
		out = append(out, self)
	}
	for _, p := range peer {
		out = append(out, p)
	}
	return out
}

// traySettings is the /settings wire shape (g98#84). AllowIncoming is the
// GUI-facing negation of the ShieldsUp pref (human 2026-12-23): checked =
// inbound tailnet connections allowed. Enforcement is the engine's own
// inbound packet filter (filter.NewShieldsUpFilter) — no platform piece.
type traySettings struct {
	RecvFiles     bool   `json:"recvFiles"`
	TaildropDir   string `json:"taildropDir"`
	AllowIncoming bool   `json:"allowIncoming"`
}

func traySettingsOf(lb *ipnlocal.LocalBackend) traySettings {
	return traySettings{RecvFiles:     taildrop.RecvAllowed9x(),
		TaildropDir:   taildrop.RecvDir9x(),
		AllowIncoming: !lb.Prefs().ShieldsUp()}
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
		json.NewEncoder(w).Encode(trayStatusOf(lb, started, logf))
	})
	// go98 (g98#71): /nodes — the GUI's node list, as a FLAT line protocol.
	// The /status JSON schema is load-bearing for the tray's byte-window
	// scanner; the C GUI gets something it can parse with strtok instead:
	// one line per node, tab-separated:
	//   tag \t name \t ip \t online \t lastSeen \t exitOpt \t exitSel \t os \t user \t stableID
	// tag is "self" or "peer"; online is true/false; lastSeen is RFC3339 or
	// "-"; the exit flags are true/false; user is the OWNER's display name
	// (fallback: login name, then user-<id>) so the GUI can group by user
	// like the real Tailscale app; stableID (g98#118, last column so old
	// GUIs that read nine fields ignore it) is what the file-put endpoint
	// addresses a target by. Plain text, one Write.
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
		// the selected-exit answer is stabilized against the prefs
		// (ts98ExitSelStable, g98#106 follow-up) — the raw per-computation
		// flag was measured flapping around prefs transitions.
		selIP := ts98ExitSelStable(lb, stPeerSlice(st.Self, st.Peer), logf)

		/* Display name (human 2026-12-23): HostName is the machine hostname and
		 * Apple-platform peers all carry generic ones (measured on a live
		 * tailnet: two tvOS peers both "apple-tv", two iOS peers both
		 * "localhost", two Windows peers both "Craigs-Big-Rig"), while other
		 * clients show the control-plane node name. Keep HostName while it is
		 * unique across the netmap; on collision or when empty, fall back to
		 * the MagicDNS label, which the control keeps unique. */
		type trayNode struct {
			tag string
			p   *ipnstate.PeerStatus
		}
		var nodes []trayNode
		push := func(tag string, p *ipnstate.PeerStatus) {
			nodes = append(nodes, trayNode{tag, p})
		}
		push("self", st.Self)
		for _, p := range st.Peer {
			push("peer", p)
		}
		hostCnt := map[string]int{}
		for _, nd := range nodes {
			if nd.p != nil && nd.p.HostName != "" {
				hostCnt[nd.p.HostName]++
			}
		}
		suffix := st.MagicDNSSuffix
		pickName := func(p *ipnstate.PeerStatus) string {
			if p == nil {
				return "-"
			}
			if p.HostName != "" && hostCnt[p.HostName] == 1 {
				return p.HostName
			}
			dn := strings.TrimSuffix(p.DNSName, ".")
			if suffix != "" {
				dn = strings.TrimSuffix(dn, "."+suffix)
			}
			if dn != "" {
				return dn
			}
			if p.HostName != "" {
				return p.HostName
			}
			return "-"
		}

		var b strings.Builder
		for _, nd := range nodes {
			tag, p := nd.tag, nd.p
			name, ip, os := "-", "-", "-"
			seen, on, eo, es := "-", false, false, false
			user, sid := "-", "-"
			if p != nil {
				/* PeerStatus.ID is the tailcfg.NodeID string the file-put
				 * endpoint addresses by — the same value the CLI's
				 * getTargetStableID returns (cmd/tailscale/cli/file.go). */
				if p.ID != "" {
					sid = string(p.ID)
				}
				name = pickName(p)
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
				es = selIP != "" && ip == selIP
				user = userName(p.UserID)
			}
			fmt.Fprintf(&b, "%s\t%s\t%s\t%t\t%s\t%t\t%t\t%s\t%s\t%s\n",
				tag, name, ip, on, seen, eo, es, os, user, sid)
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
			json.NewEncoder(w).Encode(traySettingsOf(lb))
		case "PUT":
			var in struct {
				RecvFiles     *bool `json:"recvFiles"`
				AllowIncoming *bool `json:"allowIncoming"`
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
			if in.AllowIncoming != nil {
				/* GUI-checked means incoming allowed: the negation of the
				 * ShieldsUp pref, applied through the same EditPrefs path the
				 * CLI's `tailscale set --shields-up` uses. */
				if _, err := lb.EditPrefs(&ipn.MaskedPrefs{
					Prefs:        ipn.Prefs{ShieldsUp: !*in.AllowIncoming},
					ShieldsUpSet: true,
				}); err != nil {
					http.Error(w, "shields-up pref not applied: "+err.Error(),
						http.StatusInternalServerError)
					return
				}
				logf("ts98 settings: allowIncoming=%t", *in.AllowIncoming)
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
			json.NewEncoder(w).Encode(traySettingsOf(lb))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// go98 (g98#91): /accounts + /logout on the state-directory account
	// system (g98#91b): an account IS a tailscaled state directory
	// (TS98DSTATE default, TS98ACCT\NN extras); switching = the tray
	// respawns the daemon with a different --statedir. Zero upstream APIs
	// by design, so a rebase never shifts account handling.
	//
	//   GET  /accounts         the daemon's own account; ?id=NN another's
	//     answers one state line + one acct line:
	//       state <BackendState> <haveNodeKey> <curToken>
	//       acct  <token> <display> <email> <tailnet> <name>
	//     (identity from the directory's own tailscaled.state; the TRAY
	//     enumerates directories because the Go fork's dir open fails #5
	//     on 98 -- measured 2026-12-16).
	//   POST /logout     lb.Logout; NeedsLogin until re-auth. Deleting the
	//                    folder is the guaranteed key wipe.
	//                    folder is the guaranteed key wipe.
	mux.HandleFunc("/accounts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id := r.URL.Query().Get("id")
		if id == "" {
			id = ts98CurToken()
		} else if id != "DEFAULT" {
			ok := len(id) >= 1 && len(id) <= 3
			for i := 0; ok && i < len(id); i++ {
				if strings.IndexByte("0123456789", id[i]) < 0 {
					ok = false
				}
			}
			if !ok {
				http.Error(w, "bad id", http.StatusBadRequest)
				return
			}
		}
		dir := ts98DefaultStatedir
		if id != "DEFAULT" {
			dir = ts98AcctRoot + "\\" + id
		}
		disp, email, tailnet := ts98AcctIdentity(dir)
		state, haveKey := "NoState", false
		if st := lb.Status(); st != nil {
			state, haveKey = st.BackendState, st.HaveNodeKey
		}
		var b strings.Builder
		fmt.Fprintf(&b, "state\t%s\t%t\t%s\n", state, haveKey, ts98CurToken())
		fmt.Fprintf(&b, "acct\t%s\t%s\t%s\t%s\t%s\n",
			id, disp, email, tailnet, email)
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte(b.String()))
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
	// the Win98 guest 2026-12-15: 0 of 4 even to a node that answers pings from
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
		// the tray before the process goes away. Then reap: stop the pump and
		// clear out any in-flight route/ipconfig child before exiting
		// (g98#109 — an orphaned route.exe console is the "you must quit this
		// program" chain on shutdown). The tray's 2 s socket timeout may fire
		// first; the daemon finishes reaping and exits regardless.
		go func() {
			time.Sleep(500 * time.Millisecond)
			ts98ReapChildren(logf, 2*time.Second)
			os.Exit(0)
		}()
	})

	ln, err := net.Listen("tcp", trayAPIAddr)
	if err != nil {
		logf("ts98 tray API: listen %s: %v -- the tray will see the node as not running", trayAPIAddr, err)
		return
	}
	logf("ts98 tray API listening on %s", trayAPIAddr)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	srv.Serve(ln)
}
