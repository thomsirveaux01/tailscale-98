// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tstime"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/httphdr"
)

var (
	metricPutCalls = clientmetric.NewCounter("peerapi_put")
)

// canPutFile reports whether h can put a file ("Taildrop") to this node.
func canPutFile(h ipnlocal.PeerAPIHandler) bool {
	if h.Peer().UnsignedPeerAPIOnly() {
		// Unsigned peers can't send files.
		return false
	}
	return h.IsSelfUntagged() || h.PeerCaps().HasCapability(peercap.FileSharingSend)
}

func handlePeerPut(h ipnlocal.PeerAPIHandler, w http.ResponseWriter, r *http.Request) {
	ext, ok := ipnlocal.GetExt[*Extension](h.LocalBackend())
	if !ok {
		http.Error(w, "miswired", http.StatusInternalServerError)
		return
	}
	handlePeerPutWithBackend(h, ext, w, r)
}

// extensionForPut is the subset of taildrop extension that taildrop
// file put needs. This is pulled out for testability.
type extensionForPut interface {
	manager() *manager
	hasCapFileSharing() bool
	Clock() tstime.Clock
}

func handlePeerPutWithBackend(h ipnlocal.PeerAPIHandler, ext extensionForPut, w http.ResponseWriter, r *http.Request) {
	if r.Method == "PUT" {
		metricPutCalls.Add(1)
	}

	taildropMgr := ext.manager()
	if taildropMgr == nil {
		h.Logf("taildrop: no taildrop manager")
		http.Error(w, "failed to get taildrop manager", http.StatusInternalServerError)
		return
	}

	if !canPutFile(h) {
		// go98: every rejection branch below logs method + escaped path so
		// TS98D.LOG can answer "where did the sender's request die?" without
		// guessing (upstream rejects silently; that was undiagnosable on 9x).
		h.Logf("taildrop: put REJECTED 403 no-send-cap from %v path=%q", h.Peer().ComputedName, r.URL.EscapedPath())
		http.Error(w, ErrNoTaildrop.Error(), http.StatusForbidden)
		return
	}
	if !ext.hasCapFileSharing() {
		h.Logf("taildrop: put REJECTED 403 no-filesharing-cap from %v path=%q", h.Peer().ComputedName, r.URL.EscapedPath())
		http.Error(w, ErrNoTaildrop.Error(), http.StatusForbidden)
		return
	}
	// go98 (g98#84): the local receive switch (TS98 Settings) gates inbound
	// sends independently of the control plane's capability.
	if !RecvAllowed9x() {
		h.Logf("taildrop: put REJECTED 403 recv-disabled from %v path=%q", h.Peer().ComputedName, r.URL.EscapedPath())
		http.Error(w, "this node has Taildrop receiving disabled in its TS98 settings", http.StatusForbidden)
		return
	}
	rawPath := r.URL.EscapedPath()
	prefix, ok := strings.CutPrefix(rawPath, "/v0/put/")
	if !ok {
		h.Logf("taildrop: put REJECTED 403 bad-prefix path=%q", rawPath)
		http.Error(w, "misconfigured internals", http.StatusForbidden)
		return
	}
	baseName, err := url.PathUnescape(prefix)
	if err != nil {
		h.Logf("taildrop: put REJECTED 400 unescape path=%q err=%v", rawPath, err)
		http.Error(w, ErrInvalidFileName.Error(), http.StatusBadRequest)
		return
	}
	// go98: delivery over strictness — normalize the received name (Unicode
	// spaces → space, FAT-hostile runes → '_') before validation; see
	// sanitizeBaseName. Applies to both the resume GET and the PUT so
	// partial-file matching stays consistent.
	if s := sanitizeBaseName(baseName); s != baseName {
		h.Logf("taildrop: sanitized name %q -> %q", baseName, s)
		baseName = s
	}
	enc := json.NewEncoder(w)
	switch r.Method {
	case "GET":
		id := clientID(h.Peer().StableID())
		if prefix == "" {
			// List all the partial files.
			files, err := taildropMgr.PartialFiles(id)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if err := enc.Encode(files); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				h.Logf("json.Encoder.Encode error: %v", err)
				return
			}
		} else {
			// Stream all the block hashes for the specified file.
			next, close, err := taildropMgr.HashPartialFile(id, baseName)
			if err != nil {
				h.Logf("taildrop: get REJECTED 500 hash-partial name=%q err=%v", baseName, err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer close()
			for {
				switch cs, err := next(); {
				case err == io.EOF:
					return
				case err != nil:
					http.Error(w, err.Error(), http.StatusInternalServerError)
					h.Logf("HashPartialFile.next error: %v", err)
					return
				default:
					if err := enc.Encode(cs); err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						h.Logf("json.Encoder.Encode error: %v", err)
						return
					}
				}
			}
		}
	case "PUT":
		t0 := ext.Clock().Now()
		id := clientID(h.Peer().StableID())

		var offset int64
		if rangeHdr := r.Header.Get("Range"); rangeHdr != "" {
			ranges, ok := httphdr.ParseRange(rangeHdr)
			if !ok || len(ranges) != 1 || ranges[0].Length != 0 {
				http.Error(w, "invalid Range header", http.StatusBadRequest)
				return
			}
			offset = ranges[0].Start
		}
		n, err := taildropMgr.PutFile(clientID(fmt.Sprint(id)), baseName, r.Body, offset, r.ContentLength)
		switch err {
		case nil:
			d := ext.Clock().Since(t0).Round(time.Second / 10)
			h.Logf("got put of %s in %v from %v/%v", approxSize(n), d, h.RemoteAddr().Addr(), h.Peer().ComputedName)
			io.WriteString(w, "{}\n")
		case ErrNoTaildrop:
			h.Logf("taildrop: put REJECTED 403 name=%q err=%v", baseName, err)
			http.Error(w, err.Error(), http.StatusForbidden)
		case ErrInvalidFileName:
			h.Logf("taildrop: put REJECTED 400 name=%q", baseName)
			http.Error(w, err.Error(), http.StatusBadRequest)
		case ErrFileExists:
			h.Logf("taildrop: put REJECTED 409 exists name=%q", baseName)
			http.Error(w, err.Error(), http.StatusConflict)
		default:
			h.Logf("taildrop: put REJECTED 500 name=%q len=%d off=%d err=%v", baseName, r.ContentLength, offset, err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	default:
		http.Error(w, "expected method GET or PUT", http.StatusMethodNotAllowed)
	}
}

func approxSize(n int64) string {
	if n <= 1<<10 {
		return "<=1KB"
	}
	if n <= 1<<20 {
		return "<=1MB"
	}
	return fmt.Sprintf("~%dMB", n>>20)
}
