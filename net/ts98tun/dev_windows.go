// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

package ts98tun

// dev_windows.go — the tun.Device half. Everything here is kernel32 against
// \\.\Ts98Miniport; the ABI it speaks is in frame.go.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/tailscale/wireguard-go/tun"
)

// The compiler is the authority on what tun.Device requires. If tailscale
// changes the interface, this line fails the build rather than producing a
// device that silently never gets read.
var _ tun.Device = (*Device)(nil)

const (
	genericRead  = 0x80000000
	genericWrite = 0x40000000
	openExisting = 3
)

// DefaultBuildTag is the driver contract -- 'TSH9'. Refusing a mismatched
// tag is deliberate: a stale-tag probe cost a whole guest cycle to a false
// "INVALID" (docs/20 §10.17). Since TSH6 the tag is load-bearing (GET_MAC
// does not exist before it); TSH7 was a bug fix (the driver freed a buffer
// NdisCloseConfiguration already frees, docs/20 §11.7) whose tag bump exists
// so a guest can PROVE which .sys is loaded from the log, not a file
// timestamp.
// answerable from the log rather than inferred from a file timestamp.
const DefaultBuildTag = 0x54534839

// DefaultMTU matches the driver's TS98_MTU (g98#43 made the two agree;
// before that OID_GEN_MAXIMUM_FRAME_SIZE said 1500 while the tunnel was
// 1400, so 98 could hand the miniport a frame with nowhere to put it). 1400
// not 1500: a WireGuard datagram on a 1500-byte packet is ~1580 on the link,
// which SLiRP cannot carry. Correctness fix, not a bug fix -- nothing was
// observably lost while they disagreed.
// through both ways), so g98#43 is a correctness fix, not a bug fix.
const DefaultMTU = 1400

// DefaultPollInterval prices only the FIRST frame after a quiet period --
// READ_FRAME returns immediately when a frame waits. The driver documents
// 10 ms as the expected poll period (ts98min.c TS98_IOC_READ_FRAME); the
// earlier 2 ms guess bought 8 ms of responsiveness with 5x the (buffered,
// 1568-byte kernel memset) IOCTL traffic. 5 ms splits the difference
// unmeasured-on-purpose. The real fix is a pending-IRP read with a cancel
// routine, which the driver deliberately lacks for now.
// have yet.
const DefaultPollInterval = 5 * time.Millisecond

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	// Each entry point is named exactly once, here. An earlier draft declared
	// pDeviceIoControl as NewProc("CloseHandle") and "re-bound" it in an init()
	// function; that is the copy/paste shape this pin exists to prevent, and the
	// failure it produces is silent: DeviceIoControl calls become CloseHandle
	// calls, which succeed, close the tunnel handle out from under the caller,
	// and leave every subsequent read failing on a recycled handle value.
	pCreateFileA     = kernel32.NewProc("CreateFileA")
	pDeviceIoControl = kernel32.NewProc("DeviceIoControl")
	pCloseHandle     = kernel32.NewProc("CloseHandle")
)

// Missing names any kernel32 entry point this package needs that the guest does
// not have, so a failure can say WHICH api is absent instead of failing blind —
// the same shape as internal/win32.Missing().
func Missing() []string {
	var out []string
	for _, pr := range []*syscall.LazyProc{pCreateFileA, pDeviceIoControl, pCloseHandle} {
		if err := pr.Find(); err != nil {
			out = append(out, fmt.Sprintf("kernel32!%s: %v", pr.Name, err))
		}
	}
	return out
}

// Config configures a Device. The zero value is valid.
type Config struct {
	DevicePath     string        // default \\.\Ts98Miniport
	MTU            int           // tunnel MTU reported to tsnet; default 1400
	PollInterval   time.Duration // wait between READ_FRAME polls when idle; default 5 ms
	ExpectBuildTag uint32        // refuse a driver whose tag differs; default TSH5
	Logf           func(string, ...interface{})
}

// Counts are the client's own counters. They exist because a pipeline that can
// silently discard frames is not measurable: every drop below has a reason
// attached, and Diag prints them all.
type Counts struct {
	Rx        uint64 // IPv4 frames handed to tsnet
	RxARP     uint64 // ARP frames seen from the stack
	RxUnknown uint64 // frames of an ethertype we do not forward
	RxTooBig  uint64 // frames that did not fit the caller's slab
	RxBadLen  uint64 // frames whose reported length was out of range
	RxGap     uint64 // frames the driver reported losing before delivery
	// RxErr: READ_FRAME ioctls that failed below our dispatch (g98#141: measured
	// one such failure killing a whole session via wireguard-go's fatal read path).
	RxErr uint64
	Tx    uint64 // frames injected
	TxNotIP4  uint64 // Write given something that is not IPv4 (98 has no IPv6)
	TxTooBig  uint64 // Write given a packet larger than the tunnel can carry
	TxErr     uint64 // INJECT_RAW failures
	// TxNotQueued: the driver accepted the frame but every raw slot was still
	// busy, so it was never indicated. Not folded into TxErr because the two
	// have different fixes — TxErr means the call was wrong, TxNotQueued means
	// this consumer is too slow (8 slots deep, ts98min.c TS98_RAW_SLOTS).
	TxNotQueued uint64
	ARP         uint64 // ARP replies injected (canned mode 12)
	ARPErr      uint64 // ARP injection failures
	// ArpForeign: canned replies to a who-has for an address that is NOT a
	// peer. Exit-node routing produces these by design: once a route points at
	// this adapter, the 98 stack ARPs for the internet destination itself, and
	// answering is what makes the frame reach the tunnel at all (measured
	//: 8.8.8.8 pings arrived as rxarp and died here as "unknown
	// peer"). Counted separately from ARP because a rising ArpForeign with no
	// exit node configured means something is routing at us that should not be.
	ArpForeign uint64
}

// Device is a tun.Device over the ts98 miniport.
type Device struct {
	cfg Config

	h uintptr

	// mu serialises IOCTLs. It is held for the duration of one DeviceIoControl
	// and NEVER across the idle sleep in Read — holding it there would starve
	// Write and stall the tunnel.
	//
	// Why serialise at all: the driver's rings use "write the payload, set
	// Queued last" discipline and have never been exercised against two
	// concurrent IOCTLs on one handle. Rather than assume, the client promises
	// one at a time. That promise is part of the client contract now.
	mu sync.Mutex

	ev        chan tun.Event
	evMu      sync.Mutex // guards sending on ev against Close closing it
	closed    chan struct{}
	closeOnce sync.Once

	ourIP netip.Addr // this node's tailnet IPv4; needed for ARP replies

	// stationMAC is the address the DRIVER reports for itself, asked at Open
	// (TS98_IOC_GET_MAC), and macSource is where the driver got it: false means
	// it is still the built-in default, which is every machine's address until
	// setup provisions one. Injected frames are stamped with this rather than
	// with the package constant because the stack discards a unicast-IP frame
	// whose L2 destination is not its own address (docs/20 §10.12) -- so a client
	// that guessed would black-hole exactly when the machine is configured right.
	stationMAC [6]byte
	macFromCfg bool
	//
	// known is "this address is a peer right now"; arpAt is "when we last put an
	// entry in the guest's cache for it". They are separate on purpose: a peer
	// that joined two seconds ago is known but not yet injected, and an ARP
	// REQUEST for it must be answered, not logged as a stranger.
	known  map[[4]byte]bool
	arpAt  map[[4]byte]time.Time
	seq    uint32
	logged map[string]bool

	// Reused buffers. A 1.5 KB allocation per packet on a 128 MB PII is not
	// acceptable, and these also keep the syscall arguments stable. All of them
	// are heap memory (d is heap-allocated, qOut/stB/rsB/capB are make'd): a
	// uintptr taken from stack memory and held across a syscall is not pinned,
	// and a moved stack turns a correct call into a wild pointer.
	inBuf  frameOut
	outBuf injectRaw
	arpReq injectReq2
	inB    []byte // inBuf as bytes, built once
	outB   []byte
	arpB   []byte
	qOut   []byte // ULONG: the "queued" flag. Never nil — see ioctl.
	macOut macInfo
	macB   []byte // GET_MAC output
	stB    []byte // STATS2 output
	rsB    []byte // RAWSTATS output
	lifeB  []byte // LIFESTATS output (g98#142)
	fbCnt  []byte // ULONG: the READ_FRAME_BATCH MaxCount argument (g98#143)
	fbcB   []byte // READ_FRAME_BATCH output: ULONG count + frameOut entries
	// batchUnsupported latches when the driver answers READ_FRAME_BATCH with
	// ERROR_INVALID_FUNCTION (pre-g98#143); the drain then uses READ_FRAME.
	batchUnsupported bool
	capB   []byte // ULONG: the SET_CAPTURE argument

	counts Counts
	// rxErrStreak: consecutive READ_FRAME failures, under mu. Logged on the
	// first and every 100th; a success resets it (g98#141).
	rxErrStreak uint64
}

// Open opens the miniport device, proves it is the driver we were built for, and
// turns on frame capture.
func Open(cfg Config) (*Device, error) {
	if cfg.DevicePath == "" {
		cfg.DevicePath = DefaultDevicePath
	}
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.ExpectBuildTag == 0 {
		cfg.ExpectBuildTag = DefaultBuildTag
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...interface{}) {}
	}
	if m := Missing(); len(m) > 0 {
		return nil, errors.New("ts98tun: kernel32 entry points missing: " + m[0])
	}

	h, err := createFile(cfg.DevicePath)
	if err != nil {
		return nil, fmt.Errorf("ts98tun: open %s: %w (is the ts98 driver loaded and bound?)",
			cfg.DevicePath, err)
	}

	d := &Device{
		cfg:    cfg,
		h:      h,
		ev:     make(chan tun.Event, 4),
		closed: make(chan struct{}),
		arpAt:  make(map[[4]byte]time.Time),
		known:  make(map[[4]byte]bool),
		logged: make(map[string]bool),
	}
	// Byte views over the parameter blocks, built once. They must point at d's
	// own fields, so they cannot be part of the composite literal above.
	d.inB = structBytes(&d.inBuf, unsafe.Sizeof(d.inBuf))
	d.outB = structBytes(&d.outBuf, unsafe.Sizeof(d.outBuf))
	d.arpB = structBytes(&d.arpReq, unsafe.Sizeof(d.arpReq))
	d.qOut = make([]byte, 4)
	d.stB = make([]byte, stats2Len)
	d.rsB = make([]byte, unsafe.Sizeof(rawStats{}))
	d.lifeB = make([]byte, unsafe.Sizeof(lifeStats{}))
	d.fbCnt = make([]byte, 4)
	d.fbcB = make([]byte, 4+ts98BatchMax*int(unsafe.Sizeof(frameOut{})))
	d.capB = make([]byte, 4)
	d.macB = structBytes(&d.macOut, unsafe.Sizeof(d.macOut))
	d.stationMAC = StationMAC // until the driver says otherwise

	// 1. Prove the driver is the one this client matches.
	st, err := d.Stats()
	if err != nil {
		d.closeHandle()
		return nil, fmt.Errorf("ts98tun: STATS2 on %s: %w", cfg.DevicePath, err)
	}
	if st.BuildTag != cfg.ExpectBuildTag {
		d.closeHandle()
		return nil, fmt.Errorf("ts98tun: driver build tag is %08X, this client was built for %08X;"+
			" deploy the matching driver or rebuild the client", st.BuildTag, cfg.ExpectBuildTag)
	}

	// 2. Turn capture on. The delivery ring is only filled while capture is on,
	// so a client that skips this reads an empty tunnel forever and has nothing
	// to show for it. Read it back: an IOCTL that "succeeded" and did nothing is
	// a shape this project has already been bitten by.
	if err := d.SetCapture(true); err != nil {
		d.closeHandle()
		return nil, err
	}
	st, err = d.Stats()
	if err != nil {
		d.closeHandle()
		return nil, err
	}
	if st.CaptureEnabled != 1 {
		d.closeHandle()
		return nil, errors.New("ts98tun: SET_CAPTURE returned OK but the driver still reports capture off")
	}

	// 3. Ask the driver which station address it actually has, and use it.
	//
	// Fatal on failure, on purpose. A guessed destination MAC is a silent black
	// hole -- frames leave, the stack drops them, and nothing anywhere reports it
	// -- which is the single failure shape this project has spent the most time
	// on. Failing at Open is the cheap version of that lesson.
	if err := d.queryStationMAC(); err != nil {
		d.closeHandle()
		return nil, err
	}

	cfg.Logf("ts98tun: opened %s tag=%08X capture=on txqdepth=%d mtu=%d mac=%s (%s)",
		cfg.DevicePath, st.BuildTag, st.TxqDepth, cfg.MTU,
		macString(d.stationMAC), map[bool]string{true: "configured", false: "BUILT-IN DEFAULT"}[d.macFromCfg])

	d.sendEvent(tun.EventUp)
	return d, nil
}

// ---- tun.Device -------------------------------------------------------------

// File reports that this queue is not backed by a descriptor, which is true:
// there is nothing here to select or poll. The read loop blocks in Read.
func (d *Device) File() *os.File { return nil }

// ts98BatchMax is how many delivery-ring frames one Read drains: the ring is
// 32 slots on older drivers and 64 from g98#143, and 32 covers both without
// knowing which. The 128 KiB batching slab wireguard-go allocates for
// BatchSize>1 holds 32 x batchStride with room to spare.
const ts98BatchMax = 32

// batchStride is one packet's share of the caller's slab: the largest frame we
// can deliver (rawFrameLen less the Ethernet header) plus the required
// inter-packet spacing.
const batchStride = rawFrameLen - ethHeader + tun.ReadPacketSpacing

// BatchSize reports ts98BatchMax: g98#143 made the read side batched (one
// READ_FRAME_BATCH per burst on a g98#143 driver, a READ_FRAME loop on older
// ones), so the engine no longer pays a per-frame call through the device.
func (d *Device) BatchSize() int { return ts98BatchMax }

func (d *Device) MTU() (int, error) { return d.cfg.MTU, nil }

func (d *Device) Name() (string, error) { return "ts98-miniport", nil }

func (d *Device) Events() <-chan tun.Event { return d.ev }

// Read drains the delivery ring, up to len(packets) frames per call: one
// READ_FRAME_BATCH on a g98#143 driver, a READ_FRAME loop on older ones (the
// per-frame ioctl cost was the measured overhead under game load). It must NOT
// return (0, nil) for "nothing yet": tstun's wrapperQueue.Read loops on
// n==0 && err==nil and calls straight back in (net/tstun/wrap.go:886), so an
// empty success is CPU-spinning recursion on one 300 MHz core. io.EOF only on
// close. Non-IPv4 frames are handled here, not passed up: ARP REQUESTs for
// known peers get canned replies -- the reactive half of keeping the ARP
// cache populated.
func (d *Device) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	if len(packets) < 1 {
		return 0, errors.New("ts98tun: Read called with no packet slots")
	}
	const off = tun.ReadPacketSpacing
	// Only the minimum useful packet is required up front; a frame that does not
	// actually fit is counted and skipped below rather than turned into a hard
	// error. Requiring a whole 1536-byte slot here would couple this code to the
	// caller's buffer sizing (wireguard-go hands us MaxContentSize + 2*spacing,
	// which is comfortably larger, but that is its business, not ours).
	if len(slab) < off+ethHeader+20 {
		return 0, fmt.Errorf("ts98tun: slab is %d bytes, need at least %d", len(slab), off+ethHeader+20)
	}

	for {
		select {
		case <-d.closed:
			return 0, io.EOF
		default:
		}

		d.mu.Lock()
		got, arpTargets, err := d.drainLocked(slab, packets)
		d.mu.Unlock()

		// Delivered frames are valid even when the drain also hit an error (the
		// Reader contract); a repeated failure streaks on the next pass.
		if got > 0 {
			for _, t := range arpTargets {
				d.answerARP(t)
			}
			return got, nil
		}
		if err != nil {
			// Tolerated, not fatal (g98#141): a ring-read failure from below our
			// dispatch (measured 2026-12-29: one I/O-manager error tore down the
			// whole engine through wireguard-go's fatal read path). Keep polling;
			// a closed device stays the only exit.
			d.counts.RxErr++
			d.rxErrStreak++
			if d.rxErrStreak == 1 || d.rxErrStreak%100 == 0 {
				d.cfg.Logf("ts98tun: ring read failed (streak=%d total=%d): %v",
					d.rxErrStreak, d.counts.RxErr, err)
			}
			select {
			case <-d.closed:
				return 0, io.EOF
			default:
			}
			time.Sleep(d.cfg.PollInterval)
			continue
		}
		if d.rxErrStreak != 0 {
			d.cfg.Logf("ts98tun: ring read recovered after %d consecutive failures", d.rxErrStreak)
			d.rxErrStreak = 0
		}
		time.Sleep(d.cfg.PollInterval)
	}
}

// drainLocked pulls frames until the ring reports empty, the slots run out, or
// a driver error stops the drain. The caller holds d.mu. It fills packets[0:got]
// at off+i*batchStride and returns the ARP-request targets to answer AFTER the
// lock is released (answerARP re-enters d.mu).
func (d *Device) drainLocked(slab []byte, packets []tun.ReadPacket) (int, []netip.Addr, error) {
	if !d.batchUnsupported {
		return d.drainBatchLocked(slab, packets)
	}
	var (
		got        int
		arpTargets []netip.Addr
	)
	for got < len(packets) {
		if err := d.readFrameLocked(); err != nil {
			return got, arpTargets, err
		}
		off := tun.ReadPacketSpacing + got*batchStride
		kind, n, target, haveARP := d.parseFrameLocked(&d.inBuf, slab, off)
		switch kind {
		case kindIPv4:
			packets[got] = tun.ReadPacket{Offset: off, Size: n}
			got++
		case kindARPReq:
			if haveARP {
				arpTargets = append(arpTargets, target)
			}
		case kindNone:
			return got, arpTargets, nil
		}
		// kindDrop: counted in parseFrameLocked; keep pulling.
	}
	return got, arpTargets, nil
}

// drainBatchLocked is the g98#143 path: one READ_FRAME_BATCH per burst.
// ERROR_INVALID_FUNCTION latches batchUnsupported and the drain falls back to
// per-frame READ_FRAME; any other error is the tolerated g98#141 kind.
func (d *Device) drainBatchLocked(slab []byte, packets []tun.ReadPacket) (int, []netip.Addr, error) {
	binary.LittleEndian.PutUint32(d.fbCnt, uint32(len(packets)))
	_, err := d.ioctl(iocReadFrameBatch, d.fbCnt, d.fbcB)
	if err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == 1 { // ERROR_INVALID_FUNCTION
			d.batchUnsupported = true
			return 0, nil, nil
		}
		return 0, nil, err
	}
	count := int(binary.LittleEndian.Uint32(d.fbcB))
	if count > len(packets) {
		count = len(packets)
	}
	var (
		got        int
		arpTargets []netip.Addr
	)
	for i := 0; i < count; i++ {
		base := 4 + i*int(unsafe.Sizeof(frameOut{}))
		f := (*frameOut)(unsafe.Pointer(&d.fbcB[base]))
		off := tun.ReadPacketSpacing + got*batchStride
		kind, n, target, haveARP := d.parseFrameLocked(f, slab, off)
		switch kind {
		case kindIPv4:
			packets[got] = tun.ReadPacket{Offset: off, Size: n}
			got++
		case kindARPReq:
			if haveARP {
				arpTargets = append(arpTargets, target)
			}
		}
	}
	return got, arpTargets, nil
}

// parseFrameLocked classifies one delivered driver frame and copies the IPv4
// payload into slab at off. The caller holds d.mu; every counter update lives
// here so the batch and single paths cannot drift.
func (d *Device) parseFrameLocked(f *frameOut, slab []byte, off int) (kind int, n int, arpTarget netip.Addr, haveARP bool) {
	// Trust but bound: Len comes from the kernel, and slicing a 1536-byte
	// array with a length that is not in range is a panic inside the
	// client — which on this guest means a dead tunnel and no log line.
	ln := int(f.Len)
	// Gap means the driver's ring wrapped before we got here: frames were
	// lost BEFORE this one, not in it. Count it loudly and still deliver
	// the frame — dropping a good packet because an earlier one was lost
	// would turn a slow consumer into packet loss on top of the loss it
	// already caused.
	if f.Gap != 0 {
		d.counts.RxGap += uint64(f.Gap)
	}
	switch {
	case f.Seq == 0:
		return kindNone, 0, netip.Addr{}, false
	case f.Truncated != 0:
		d.counts.RxTooBig++
		return kindDrop, 0, netip.Addr{}, false
	case ln < ethHeader || ln > rawFrameLen:
		d.counts.RxBadLen++
		return kindDrop, 0, netip.Addr{}, false
	case ethTypeOf(f.Data[:]) == 0x0800 && isIPv4(f.Data[ethHeader:ln]):
		n = ln - ethHeader
		if n > len(slab)-off {
			d.counts.RxTooBig++
			return kindDrop, 0, netip.Addr{}, false
		}
		copy(slab[off:], f.Data[ethHeader:ln])
		d.counts.Rx++
		return kindIPv4, n, netip.Addr{}, false
	case ethTypeOf(f.Data[:]) == 0x0806:
		d.counts.RxARP++
		if v, ok := parseARP(f.Data[:ln]); ok && v.op == 1 {
			return kindARPReq, 0, addr4(v.targetIP), true
		}
		return kindARP, 0, netip.Addr{}, false
	default:
		d.counts.RxUnknown++
		return kindDrop, 0, netip.Addr{}, false
	}
}

// Write hands each packet to the driver as a complete Ethernet frame. The
// header is not decoration: the destination MUST be the station MAC the
// driver reports (adopted at Open so the two cannot drift) -- a unicast-IP
// frame with a broadcast L2 destination is discarded before IP input (docs/20
// §10.12) -- and the source is the driver's fixed PeerMAC because that is
// what the canned ARP reply announces; the entry and the frames must agree.
// Non-IPv4 and oversized packets are dropped and COUNTED, not errored: a
// policy drop must not make WireGuard tear down and retry forever, and the
// caller only checks the error (wireguard-go device/receive.go:567).
// counting is the only channel that reaches anyone.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset > len(b) {
			continue
		}
		pkt := b[offset:]
		if len(pkt) == 0 {
			continue
		}
		if !isIPv4(pkt) {
			d.mu.Lock()
			d.counts.TxNotIP4++
			d.mu.Unlock()
			continue
		}

		d.mu.Lock()
		n, ok := d.outBuf.setFrame(pkt, d.stationMAC, PeerMAC)
		if !ok {
			d.counts.TxTooBig++
			d.mu.Unlock()
			continue
		}
		d.seq++
		d.outBuf.Len = uint32(n)
		d.outBuf.ID = d.seq
		// The ioctl input is the 8-byte header PLUS n frame bytes: the driver
		// checks InLen >= 8+60 and then copies Req->Data[0..Len), so the header
		// must be included and the tail beyond the frame must not be.
		_, err := d.ioctl(iocInjectRaw, d.outB[:injectRawDataOffset+n], d.qOut)
		if err != nil {
			d.counts.TxErr++
		} else if d.qOut[0] != 1 {
			// Accepted but not queued: every raw slot was still busy. Counted
			// separately from TxErr because the fix is different (the consumer
			// is too slow, not the caller wrong).
			d.counts.TxNotQueued++
			d.mu.Unlock()
			continue
		} else {
			d.counts.Tx++
		}
		d.mu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		d.mu.Lock()
		if d.h != 0 {
			// Best effort, and inline rather than via SetCapture because this
			// method already holds d.mu: stop the driver copying frames into a
			// ring that nobody reads any more.
			binary.LittleEndian.PutUint32(d.capB, 0)
			d.ioctl(iocSetCapture, d.capB, nil) //nolint:errcheck // closing anyway
			syscall.SyscallN(pCloseHandle.Addr(), uintptr(d.h))
			d.h = 0
		}
		d.mu.Unlock()

		d.evMu.Lock()
		close(d.ev)
		d.evMu.Unlock()
	})
	return nil
}

// ---- the client contract, which is not in tun.Device ------------------------

// SetOurIPv4 tells the device this node's tailnet address. It is needed only
// for ARP replies, and tsnet only knows it after Up(), while Tun must be set
// before Start — hence the setter rather than a Config field.
func (d *Device) SetOurIPv4(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap() // tailscale hands out plain v4; a 4-in-6 must not fail Is4
	if !ip.Is4() {
		return
	}
	d.mu.Lock()
	changed := d.ourIP != ip
	d.ourIP = ip
	d.mu.Unlock()
	// Only on change: the pump re-sends the same address every 5 s, and an
	// unconditional line here buried every other diagnostic in TS98D.LOG
	// (measured: one line per tick for the daemon's whole life).
	if changed {
		d.cfg.Logf("ts98tun: our tailnet IPv4 %s (ARP replies now possible)", ip)
	}
}

// SyncPeers makes sure the stack has an ARP entry for every peer, injecting a
// canned mode-12 reply for any peer that is new or whose entry is older than
// minInterval. 98 expires ARP entries, so "once at startup" is not enough; the
// caller re-runs this on a timer.
//
// Peers that disappear are dropped from the table so they re-inject if they come
// back.
func (d *Device) SyncPeers(ips []netip.Addr, minInterval time.Duration) (int, error) {
	want := make(map[[4]byte]bool, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			want[ip.As4()] = true
		}
	}

	d.mu.Lock()
	for k := range d.known {
		if !want[k] {
			// Peer gone: forget it, so a return re-injects, and so a later ARP
			// request for it is correctly a stranger.
			delete(d.known, k)
			delete(d.arpAt, k)
		}
	}
	for k := range want {
		d.known[k] = true
	}
	d.mu.Unlock()

	var injected int
	var firstErr error
	now := time.Now()
	for k := range want {
		d.mu.Lock()
		last, seen := d.arpAt[k]
		d.mu.Unlock()
		if seen && now.Sub(last) < minInterval {
			continue
		}
		if err := d.addPeer(addr4(k)); err != nil && firstErr == nil {
			firstErr = err
		}
		injected++
	}
	return injected, firstErr
}

// AddPeer injects an ARP reply for one peer now, ignoring the refresh interval.
// This is the reactive path: it is what answers an ARP REQUEST the stack sent
// because its cache had no entry.
func (d *Device) AddPeer(ip netip.Addr) error { return d.addPeer(ip) }

func (d *Device) addPeer(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is4() {
		return nil // this adapter speaks IPv4 only; Windows 98 has no IPv6
	}
	peer := ip.As4()

	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.ourIP.Is4() {
		// Not an error worth tearing the tunnel over: it means a peer appeared
		// before Up() finished reporting our address. The next SyncPeers will
		// get it. (The Is4 check MUST precede As4: As4 on a zero Addr panics —
		// measured on the Win98 guest, a startup ARP hitting this path with
		// ourIP still zero killed the daemon with "As4 called on IP zero value".)
		return errNoOurIP
	}
	our := d.ourIP.As4()

	// CANNED mode 12, not a hand-built raw ARP frame. This is the single most
	// important line in the file: a raw INJECT_RAW ARP reply does NOT populate
	// the ARP cache, while this path does, and that difference is the whole
	// reason the round trip failed in one configuration and closed in the other
	// (docs/20 §10.20). DstAddr is OUR address (the reply's target) and SrcAddr
	// is the PEER's (the address being announced) — that is how the driver's
	// mode-12 builder reads them (ts98min.c:1000, Ts98ArpAt).
	d.arpReq = injectReq2{}
	copy(d.arpReq.DstAddr[:], our[:])
	copy(d.arpReq.SrcAddr[:], peer[:])
	d.seq++
	d.arpReq.ID = d.seq
	d.arpReq.Mode = modeARPReply
	// DstMac and SrcMac stay zero so the driver uses the mode's own defaults
	// (dst broadcast, src PeerMAC). That is byte-for-byte the frame proven to
	// work; §10.20 also ruled the L2 destination out as a variable, so filling
	// these in would be an unmeasured change dressed up as an improvement.

	// Real output buffer AND a non-nil lpBytesReturned. Passing NULL for the
	// latter is a null-pointer write inside kernel32 — it took the guest down
	// with "invalid page fault in module KERNEL32.DLL ... EAX=00000000"
	// (defect 8, docs/20 §10.20).
	_, err := d.ioctl(iocInjectV2, d.arpB[:], d.qOut)
	if err != nil {
		d.counts.ARPErr++
		return err
	}
	if d.qOut[0] != 1 {
		d.counts.ARPErr++
		return fmt.Errorf("ts98tun: ARP reply for %s was not queued (driver returned %d)", ip, d.qOut[0])
	}
	d.arpAt[peer] = time.Now()
	d.counts.ARP++
	return nil
}

// answerARP replies to any unicast IPv4 who-has, peer or not: a TUN-shaped
// adapter is a gateway for whatever the OS routes at it, so answering every
// unicast is what lets an exit-node route deliver frames to the tunnel --
// the engine then decides peer-vs-forward-vs-drop. Non-peer answers are
// counted (ArpForeign) and logged once per address. Broadcast/multicast
// targets and our own address are never answered.
// our own address are never answered.
func (d *Device) answerARP(target netip.Addr) {
	target = target.Unmap()
	if !target.Is4() {
		return
	}
	tb := target.As4()
	if target.IsMulticast() || target.IsLoopback() || tb[0] == 0 || tb[0] >= 240 {
		// never claim a non-unicast address: 0/8, loopback, 224/4, or class E
		// (240/4, which contains 255.255.255.255 — netip has no IsBroadcast)
		return
	}
	d.mu.Lock()
	// As4 only after the Is4 check — As4 on a zero Addr panics (measured
	//: the first inbound ARP before the pump had set ourIP killed
	// the daemon at startup; "panic: As4 called on IP zero value" caught on
	// the guest console via a foreground run).
	haveOur := d.ourIP.Is4()
	var our [4]byte
	if haveOur {
		our = d.ourIP.As4()
	}
	_, known := d.known[tb]
	d.mu.Unlock()

	if haveOur && our == tb {
		return // our own address is the stack's business, not ours
	}
	if !known {
		d.logOnce("arp-foreign-"+target.String(),
			"ts98tun: ARP request for %s (not a peer); answering as the routed gateway", target)
	}
	// The stack just told us it has no entry. Do not answer it from a
	// rate-limited cache — answer it.
	if err := d.addPeer(target); err != nil {
		d.cfg.Logf("ts98tun: reactive ARP for %s failed: %v", target, err)
		return
	}
	if !known {
		d.mu.Lock()
		d.counts.ArpForeign++
		d.mu.Unlock()
	}
	d.cfg.Logf("ts98tun: answered ARP request for %s", target)
}

// Stats reads the driver's counters.
func (d *Device) Stats() (stats2, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var s stats2
	if d.h == 0 {
		return s, errors.New("ts98tun: device closed")
	}
	// STATS2 is frozen at 80 bytes and the driver refuses a smaller buffer, so
	// the output length here is part of the ABI, not an implementation detail.
	if _, err := d.ioctl(iocStats2, nil, d.stB); err != nil {
		return s, err
	}
	return *(*stats2)(unsafe.Pointer(&d.stB[0])), nil
}

// RawStats reads the driver's raw-inject counters.
func (d *Device) RawStats() (rawStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var rs rawStats
	if d.h == 0 {
		return rs, errors.New("ts98tun: device closed")
	}
	if _, err := d.ioctl(iocRawStats, nil, d.rsB); err != nil {
		return rs, err
	}
	return *(*rawStats)(unsafe.Pointer(&d.rsB[0])), nil
}

// LifeStats reads the driver's bind/unbind/reset breadcrumb counters
// (g98#142). A driver predating that change answers the IOCTL with an error;
// callers treat that as "not supported".
func (d *Device) LifeStats() (lifeStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var ls lifeStats
	if d.h == 0 {
		return ls, errors.New("ts98tun: device closed")
	}
	if _, err := d.ioctl(iocLifeStats, nil, d.lifeB); err != nil {
		return ls, err
	}
	return *(*lifeStats)(unsafe.Pointer(&d.lifeB[0])), nil
}

// SetCapture turns the driver's frame capture on or off. Off is a diagnostic
// switch: with capture off the delivery ring stops filling, which is how you
// tell a stalled stack apart from a stalled client.
func (d *Device) SetCapture(on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.h == 0 {
		return errors.New("ts98tun: device closed")
	}
	var v uint32
	if on {
		v = 1
	}
	binary.LittleEndian.PutUint32(d.capB, v)
	_, err := d.ioctl(iocSetCapture, d.capB, nil)
	return err
}

// ClientCounts returns a copy of the client's counters.
func (d *Device) ClientCounts() Counts {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts
}

// Diag is one line for the log, because the value of counters is that they get
// printed during a run rather than reconstructed after one.
func (d *Device) Diag() string {
	c := d.ClientCounts()
	s, err := d.Stats()
	if err != nil {
		return fmt.Sprintf("ts98tun client: rx=%d tx=%d arp=%d rxgap=%d rxbig=%d txnotip4=%d txbig=%d txerr=%d (driver stats: %v)",
			c.Rx, c.Tx, c.ARP, c.RxGap, c.RxTooBig, c.TxNotIP4, c.TxTooBig, c.TxErr, err)
	}
	// Raw-inject counters ride on the SAME line as everything else on
	// purpose: the concurrent-traffic loss could not be attributed
	// with the counters then printed. Two suspects survive -- INJECT_RAW
	// refusing a slot (visible ONLY as RawBusy/RawRejected) and in-stack
	// drops -- and a counter reachable only through a separate probe is not
	// there when the run happens.
	// separate probe is a counter that is not there when the run happens.
	rs, rerr := d.RawStats()
	if rerr != nil {
		return fmt.Sprintf("ts98tun client: rx=%d tx=%d arp=%d rxarp=%d rxunk=%d rxgap=%d rxbig=%d txnotip4=%d txbig=%d txerr=%d"+
			" | driver: sent=%d indicated=%d txqDelivered=%d txqDrops=%d capture=%d | raw: %v",
			c.Rx, c.Tx, c.ARP, c.RxARP, c.RxUnknown, c.RxGap, c.RxTooBig, c.TxNotIP4, c.TxTooBig, c.TxErr,
			s.FramesSent, s.FramesIndicated, s.TxqDelivered, s.TxqDrops, s.CaptureEnabled, rerr)
	}
	// g98#142: lifecycle breadcrumb rides the same line; "n/a" on a driver
	// that predates the IOCTL is the expected reading, not an error.
	life := "n/a"
	if ls, lerr := d.LifeStats(); lerr == nil {
		life = fmt.Sprintf("init=%d halt=%d reset=%d last=%d", ls.InitCount, ls.HaltCount, ls.ResetCount, ls.LastEvent)
	}
	return fmt.Sprintf("ts98tun client: rx=%d tx=%d arp=%d arpf=%d noqueue=%d rxarp=%d rxunk=%d rxgap=%d rxerr=%d rxbig=%d txnotip4=%d txbig=%d txerr=%d"+
		" | driver: sent=%d indicated=%d txqDelivered=%d txqDrops=%d capture=%d"+
		" | raw: inj=%d indic=%d busy=%d rej=%d lastlen=%d"+
		" | life: %s",
		c.Rx, c.Tx, c.ARP, c.ArpForeign, c.TxNotQueued, c.RxARP, c.RxUnknown, c.RxGap, c.RxErr, c.RxTooBig, c.TxNotIP4, c.TxTooBig, c.TxErr,
		s.FramesSent, s.FramesIndicated, s.TxqDelivered, s.TxqDrops, s.CaptureEnabled,
		rs.RawInjected, rs.RawIndicated, rs.RawBusy, rs.RawRejected, rs.RawLastLen, life)
}

// ---- internals --------------------------------------------------------------

const (
	kindNone = iota
	kindIPv4
	kindARP
	kindARPReq
	kindDrop
)

var errNoOurIP = errors.New("ts98tun: our tailnet IPv4 is not set yet (SetOurIPv4)")

// ioctl runs one METHOD_BUFFERED control code. d.mu must be held.
//
// lpBytesReturned is never nil. That is not style: on a synchronous handle
// kernel32 writes through it, and passing NULL is a null-pointer write inside
// kernel32 (defect 8).
func (d *Device) ioctl(code uint32, in, out []byte) (int, error) {
	if d.h == 0 {
		return 0, errors.New("ts98tun: device closed")
	}
	var inPtr, outPtr uintptr
	var inN, outN uint32
	if len(in) > 0 {
		inPtr = uintptr(unsafe.Pointer(&in[0]))
		inN = uint32(len(in))
	}
	if len(out) > 0 {
		outPtr = uintptr(unsafe.Pointer(&out[0]))
		outN = uint32(len(out))
	}
	var returned uint32
	// SyscallN, not LazyProc.Call: Call boxes GetLastError into an error that is
	// non-nil even on success, which makes "did it fail?" unanswerable.
	r1, _, e1 := syscall.SyscallN(pDeviceIoControl.Addr(),
		uintptr(d.h), uintptr(code), inPtr, uintptr(inN),
		outPtr, uintptr(outN), uintptr(unsafe.Pointer(&returned)), 0)
	runtime.KeepAlive(in)
	runtime.KeepAlive(out)
	runtime.KeepAlive(returned)
	if r1 == 0 {
		// Numeric code alongside the text: the text alone does not say which
		// Win32 error it was (g98#141).
		return 0, fmt.Errorf("DeviceIoControl(0x%08X) failed: win32 %d: %w", code, uint32(e1), e1)
	}
	return int(returned), nil
}

// readFrameLocked pulls the next frame into d.inBuf. Seq==0 with no error means
// "nothing right now", which the driver documents as a success, not a failure.
func (d *Device) readFrameLocked() error {
	d.inBuf.Seq = 0
	_, err := d.ioctl(iocReadFrame, nil, d.inB)
	return err
}

func (d *Device) sendEvent(e tun.Event) {
	d.evMu.Lock()
	defer d.evMu.Unlock()
	select {
	case d.ev <- e:
	default:
		// The channel is 4 deep and we emit two events in a lifetime. Dropping
		// rather than blocking is the right trade: a stalled event consumer must
		// not stall the data path. The default case also makes a send after
		// Close a no-op instead of a panic.
	}
}

// closeHandle releases the device handle without touching the event channel.
// Used by Open's failure paths, where the Device was never handed to anyone.
func (d *Device) closeHandle() {
	d.mu.Lock()
	if d.h != 0 {
		syscall.SyscallN(pCloseHandle.Addr(), uintptr(d.h))
		d.h = 0
	}
	d.mu.Unlock()
}

// logOnce keeps a repeated diagnostic to one line per key, so a peer the guest
// keeps ARPing for is visible without filling the log.
func (d *Device) logOnce(key, format string, a ...interface{}) {
	d.mu.Lock()
	if d.logged == nil {
		d.logged = make(map[string]bool)
	}
	fresh := !d.logged[key]
	d.logged[key] = true
	d.mu.Unlock()
	if fresh {
		d.cfg.Logf(format, a...)
	}
}

func createFile(path string) (uintptr, error) {
	b, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	// CreateFileA takes SEVEN arguments; an earlier draft passed eight,
	// shifting OPEN_EXISTING into dwFlagsAndAttributes, and Win98 answered
	// ERROR_FILE_NOT_FOUND -- "the driver is not loaded" about a driver that
	// was up and answering OID queries. A wrong argument count neither fails
	// to compile nor fails safely; count against the prototype.
	// not fail safely. Count them against the prototype, not against each other.
	r0, _, e1 := syscall.SyscallN(pCreateFileA.Addr(),
		uintptr(unsafe.Pointer(b)),        // lpFileName
		uintptr(genericRead|genericWrite), // dwDesiredAccess
		0,                                 // dwShareMode: no sharing, so a
		0,                                 //   second client fails loudly
		uintptr(openExisting),             // dwCreationDisposition
		0,                                 // dwFlagsAndAttributes
		0)                                 // hTemplateFile
	runtime.KeepAlive(b)
	if r0 == ^uintptr(0) {
		return 0, e1
	}
	return r0, nil
}

func structBytes[T any](v *T, n uintptr) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), n)
}

func addr4(b [4]byte) netip.Addr { return netip.AddrFrom4(b) }

// ---- the adapter's own address ----------------------------------------------

// queryStationMAC asks the driver which station address it is using and adopts
// it. See Device.stationMAC for why guessing is not an option.
func (d *Device) queryStationMAC() error {
	if len(d.macB) != int(unsafe.Sizeof(d.macOut)) {
		return errors.New("ts98tun: GET_MAC buffer is not sizeof(macInfo)")
	}
	d.macOut = macInfo{}
	n, err := d.ioctl(iocGetMAC, nil, d.macB)
	if err != nil {
		return fmt.Errorf("ts98tun: GET_MAC: %w (does the loaded driver have the GET_MAC ioctl?)", err)
	}
	if n != int(unsafe.Sizeof(d.macOut)) {
		// A short answer means the tail of macOut is bytes we never received, and
		// Source/RawLen are exactly the fields out there. Read nothing, say so.
		return fmt.Errorf("ts98tun: GET_MAC returned %d bytes, want %d", n, int(unsafe.Sizeof(d.macOut)))
	}
	if d.macOut.Mac == [6]byte{} {
		return fmt.Errorf("ts98tun: GET_MAC returned an all-zero address; the driver reported source=%d rawlen=%d",
			d.macOut.Source, d.macOut.RawLen)
	}
	d.stationMAC = d.macOut.Mac
	d.macFromCfg = d.macOut.Source != 0
	if !d.macFromCfg {
		d.cfg.Logf("ts98tun: NOTE the adapter is on its built-in default address %s;"+
			" run `ts98 setup` to give this machine its own", macString(d.stationMAC))
	}
	return nil
}

// StationAddress reports the address the driver is using and whether it came
// from the adapter's configuration (true) or the driver's built-in default
// (false). Zero value before Open has finished.
func (d *Device) StationAddress() (mac [6]byte, fromConfig bool) {
	return d.stationMAC, d.macFromCfg
}

// macString renders an address the way the registry and the INF store it.
func macString(m [6]byte) string {
	return fmt.Sprintf("%02X-%02X-%02X-%02X-%02X-%02X", m[0], m[1], m[2], m[3], m[4], m[5])
}
