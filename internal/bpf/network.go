//go:build linux && ebpf

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// NetConnKey mirrors `struct net_key` in programs/network.bpf.c 1:1.
// 40 bytes, no padding besides the trailing _pad. cilium/ebpf can iterate
// a HASH map returning this struct directly when sizes match.
type NetConnKey struct {
	DAddr  [16]byte
	SAddr  [16]byte
	DPort  uint16
	SPort  uint16
	Family uint16
	_      uint16 // pad
}

// NetConnVal mirrors `struct net_val`. 72 bytes.
type NetConnVal struct {
	FirstSeenNs   uint64
	LastSeenNs    uint64
	SynSentNs     uint64
	EstablishedNs uint64
	RTTNs         uint64
	TxBytes       uint64
	RxBytes       uint64
	State         uint32
	Retransmits   uint32 // #56 — running tcp_retransmit_skb count
	Flags         uint32 // netFlag*
	_             uint32
}

// Flags on a net_val — must match NET_F_* in programs/network.bpf.c.
const (
	// netFlagRTT: RTTNs is a measurement — the program saw this connection's
	// handshake. Without it RTTNs is 0 because nothing was measured, which is
	// every accepted connection and every one older than the capture.
	netFlagRTT uint32 = 1
	// netFlagConnected / netFlagAccepted: the program saw the socket's open,
	// active (the target connect()ed it) or passive (its handshake completed
	// as a listener's child), #195. At most one is set; neither means nobody
	// saw the open.
	netFlagConnected uint32 = 2
	netFlagAccepted  uint32 = 4
)

// netOrigin decodes a net_val's origin flags.
func netOrigin(flags uint32) NetOrigin {
	switch {
	case flags&netFlagConnected != 0:
		return NetOriginConnected
	case flags&netFlagAccepted != 0:
		return NetOriginAccepted
	}
	return NetOriginUnknown
}

// Net error kinds — must match NET_ERR_* in programs/network.bpf.c.
const (
	NetErrRefused    uint32 = 0
	NetErrReset      uint32 = 1
	NetErrRetransmit uint32 = 2
)

// NetErrorRecord is the 1:1 layout of struct net_error_event in
// programs/network.bpf.c. Fixed size 64 bytes; binary.LittleEndian parses it
// directly from the ring buffer. Key is the connection 5-tuple (network-order
// addrs, host-order ports), decoded the same way as net_conn_map keys.
type NetErrorRecord struct {
	TsNs        uint64
	Key         NetConnKey // 40 bytes
	Kind        uint32
	Retransmits uint32
	DetailNs    uint64
}

// NetSnapshot is the user-friendly format returned by Stats() — the 5-tuple
// already decoded into net.IP + ports in host order, with RTT computed.
type NetSnapshot struct {
	// Key is the map key this entry came from, so a caller can delete exactly
	// what it has finished with (#133). Carried rather than rebuilt: the
	// decoded address/port fields lose the padding and byte order the key has.
	Key     NetConnKey
	Family  uint16 // 2=IPv4, 10=IPv6
	SAddr   net.IP
	DAddr   net.IP
	SPort   uint16
	DPort   uint16
	State   uint32
	RTTNs   uint64
	TxBytes uint64
	RxBytes uint64
	LastNs  uint64
	// RTTMeasured says RTTNs is a handshake the tracer timed. False means
	// RTTNs is not a measurement at all — never a 0ms handshake.
	RTTMeasured bool
	// Origin is who opened the connection, when the tracer saw it opened.
	Origin NetOrigin
}

// NetTracer loads network.bpf.o, attaches the sock:inet_sock_set_state
// tracepoint plus one byte lane (see attachByteLane), and exposes Stats() to
// read the map.
type NetTracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	cmap     *ebpf.Map
	statsMap *ebpf.Map       // net_stats: what the map refused to hold (#133)
	rb       *ringbuf.Reader // #56 — net_error_events channel
	// ByteLane names what counts the bytes: NetByteLaneTracepoint or
	// NetByteLaneKprobe.
	ByteLane string
	// Gaps say what the tracer attached and still cannot see (#210): an error
	// event that did not attach, and the kprobe byte lane, whose coverage no
	// host can prove. Empty when every point it hooks is a tracepoint that
	// attached. The probe set reports a tracer with gaps as partial.
	Gaps []string
}

// netErrorEvents are the tp_btf programs behind the error events, and what is
// not counted without each.
var netErrorEvents = []struct{ prog, counts string }{
	{"handle_tcp_reset", "refused connections and resets"},
	{"handle_tcp_retransmit", "retransmits"},
}

// The two ways the tracer can count bytes.
const (
	// NetByteLaneTracepoint is sock:sock_{send,recv}_length (6.4+): the exact
	// count sock_{send,recv}msg returned, at a point the compiler cannot remove.
	NetByteLaneTracepoint = "sock_send_length/sock_recv_length tracepoints"
	// NetByteLaneKprobe is the lane for older kernels: kprobes on tcp_sendmsg
	// (the requested size) and tcp_cleanup_rbuf. The second one is an inlining
	// candidate — on a 7.2 kernel its call inside tcp_recvmsg was inlined and
	// the kprobe never saw a received byte.
	NetByteLaneKprobe = "tcp_sendmsg/tcp_cleanup_rbuf kprobes"
)

// forceNetKprobeLane makes the tracer skip the tracepoint lane, so the kprobe
// lane can be exercised on a kernel that has both. Set at build time only
// (-ldflags -X github.com/trentas/ptop/internal/bpf.forceNetKprobeLane=1);
// there is deliberately no flag for it.
var forceNetKprobeLane string

// NetKprobeLaneForced says this build skips the tracepoint byte lane, so the
// selftest knows the lane --caps predicts is not the one the tracer took.
func NetKprobeLaneForced() bool { return forceNetKprobeLane != "" }

func OpenNetTracer(target Target) (*NetTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	// The byte tracepoints have the kprobes behind them, so a layout this
	// kernel refuses moves the lane rather than failing the probe.
	spec, refusedTP, err := loadCollectionSpec(networkBPFObj, "net", "handle_send_length", "handle_recv_length")
	if err != nil {
		return nil, err
	}
	// The kernel's BTF is what the CO-RE reads relocate against, and what the
	// attach points are checked against (#210). It not loading says only that
	// it could not be read, not that the kernel has none: a kernel newer than
	// cilium/ebpf can publish BTF the library cannot parse yet (#208).
	view, err := loadKernelView(nil)
	if err != nil {
		return nil, fmt.Errorf("the network probe reads a socket's addresses through the kernel's BTF: %w", err)
	}
	t := &NetTracer{}
	// An error event the kernel does not have, or whose prototype is not what
	// its program reads, is left out of the load: a tp_btf program whose event
	// is missing would fail the whole collection, and the probe still counts
	// connections and bytes without it.
	for _, ev := range netErrorEvents {
		ap, _ := attachPointFor(ev.prog)
		v := view.check(ap)
		if v.Refused != "" {
			delete(spec.Programs, ev.prog)
			t.Gaps = append(t.Gaps, fmt.Sprintf("%s not attached (%s), so %s are not counted", v.Point(), v.Refused, ev.counts))
			continue
		}
		if ev.prog == "handle_tcp_retransmit" && v.Has["err"] {
			if err := spec.Variables["retransmit_has_err"].Set(uint32(1)); err != nil {
				return nil, fmt.Errorf("set retransmit_has_err: %w", err)
			}
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, kprobeLoadError("load net collection", err)
	}
	t.coll = coll

	targetMap := coll.Maps["net_target_pid"]
	if targetMap == nil {
		t.Close()
		return nil, errors.New("net_target_pid map missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set net_target_pid: %w", err)
	}

	t.statsMap = coll.Maps["net_stats"]
	t.cmap = coll.Maps["net_conn_map"]
	if t.cmap == nil {
		t.Close()
		return nil, errors.New("net_conn_map missing")
	}

	tpProg := coll.Programs["handle_inet_set_state"]
	if tpProg == nil {
		t.Close()
		return nil, errors.New("handle_inet_set_state program missing")
	}
	tpLink, err := link.Tracepoint("sock", "inet_sock_set_state", tpProg, nil)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("attach sock/inet_sock_set_state: %w", err)
	}
	t.links = append(t.links, tpLink)

	// The view goes out of scope with this function: it holds the parsed
	// kernel BTF, which a capture has no use for once the probe is attached.
	if err := t.attachByteLane(&view, refusedTP); err != nil {
		t.Close()
		return nil, err
	}

	// The error events (#56), at the kernel's own tracepoints (#210).
	// Non-fatal, unlike the byte lane above: without them the probe still
	// counts connections and bytes. Not silent either. Each one that is not
	// attached is a gap, and the probe set reports the probe partial, never
	// active beside error counts of zero.
	for _, ev := range netErrorEvents {
		p := coll.Programs[ev.prog]
		if p == nil {
			continue // refused before the load, and already a gap
		}
		ap, _ := attachPointFor(ev.prog)
		l, err := link.AttachTracing(link.TracingOptions{Program: p, AttachType: ebpf.AttachTraceRawTp})
		if err != nil {
			t.Gaps = append(t.Gaps, fmt.Sprintf("%s:%s not attached (%v), so %s are not counted", ap.Group, ap.Name, err, ev.counts))
			continue
		}
		t.links = append(t.links, l)
	}

	// Open the net-error ring buffer. This map is part of our own program, so
	// a miss here means a corrupt object — fatal, matching io.go/heap.go.
	errMap := coll.Maps["net_error_events"]
	if errMap == nil {
		t.Close()
		return nil, errors.New("net_error_events ringbuf missing")
	}
	rb, err := ringbuf.NewReader(errMap)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("net error ringbuf reader: %w", err)
	}
	t.rb = rb

	return t, nil
}

// attachByteLane attaches what counts the bytes: the sock_{send,recv}_length
// tracepoints where the kernel has them (6.4+) and their records are laid out
// as the programs read them (#210), the kprobes otherwise. Both
// lanes adopt a socket the target does I/O on (see network.bpf.c), so the
// choice changes how bytes are measured, never which connections are seen.
func (t *NetTracer) attachByteLane(view *kernelView, refusedTP map[string]string) error {
	var refused []string
	for _, tp := range []struct{ name, prog string }{
		{"sock_send_length", "handle_send_length"},
		{"sock_recv_length", "handle_recv_length"},
	} {
		if why, ok := refusedTP[tp.prog]; ok {
			refused = append(refused, fmt.Sprintf("tracepoint sock:%s refused (%s)", tp.name, why))
		}
	}
	if forceNetKprobeLane == "" && len(refused) == 0 {
		var tps []link.Link
		for _, tp := range []struct{ name, prog string }{
			{"sock_send_length", "handle_send_length"},
			{"sock_recv_length", "handle_recv_length"},
		} {
			p := t.coll.Programs[tp.prog]
			if p == nil {
				return fmt.Errorf("program %s missing", tp.prog)
			}
			l, err := link.Tracepoint("sock", tp.name, p, nil)
			if err != nil {
				break // pre-6.4: fall through to the kprobes
			}
			tps = append(tps, l)
		}
		if len(tps) == 2 {
			t.links = append(t.links, tps...)
			t.ByteLane = NetByteLaneTracepoint
			return nil
		}
		for _, l := range tps {
			_ = l.Close()
		}
	}

	// Fatal if these fail too: without either lane the axis has rows and no
	// bytes, and every zero it published would read as an idle connection. A
	// kprobe whose prototype is not what its program reads is refused before
	// it attaches (#210): it would read the wrong register, and a byte count
	// from the wrong register is a wrong answer, not a gap.
	kprobes := []attachPoint{}
	for _, prog := range []string{"handle_tcp_sendmsg", "handle_tcp_cleanup_rbuf"} {
		ap, _ := attachPointFor(prog)
		kprobes = append(kprobes, ap)
	}
	view.readSyms(kprobes)
	var names, others []string
	for _, ap := range kprobes {
		v := view.check(ap)
		if v.Refused != "" {
			return fmt.Errorf("kprobe %s refused: %s", ap.Name, v.Refused)
		}
		p := t.coll.Programs[ap.Program]
		if p == nil {
			return fmt.Errorf("program %s missing", ap.Program)
		}
		l, err := link.Kprobe(ap.Name, p, nil)
		if err != nil {
			return fmt.Errorf("attach kprobe %s: %w", ap.Name, err)
		}
		t.links = append(t.links, l)
		names = append(names, ap.Name)
		for _, g := range v.Gaps {
			if g != inliningGap {
				others = append(others, ap.Name+": "+g)
			}
		}
	}
	t.ByteLane = NetByteLaneKprobe
	why := "this kernel predates the sock_{send,recv}_length tracepoints (6.4)"
	switch {
	case forceNetKprobeLane != "":
		why = "this build skips the sock_{send,recv}_length tracepoints (forceNetKprobeLane)"
	case len(refused) > 0:
		why = strings.Join(refused, "; ")
	}
	t.Gaps = append(t.Gaps, fmt.Sprintf("%s, so bytes are counted at kprobes on %s; a call site inlined into its "+
		"caller never reaches one, and no host without the kernel's DWARF can rule that out (one 7.2 build inlined "+
		"tcp_cleanup_rbuf into tcp_recvmsg, and every connection read rx 0)", why, strings.Join(names, " and ")))
	t.Gaps = append(t.Gaps, others...)
	return nil
}

// NextError blocks until the next net-error event arrives from the kernel.
// Returns io.EOF once the tracer is closed. A short/garbled record is reported
// as an error but does not close the stream — the caller keeps reading.
func (t *NetTracer) NextError() (NetErrorRecord, error) {
	var rec NetErrorRecord
	if t == nil || t.rb == nil {
		return rec, errors.New("tracer not initialized")
	}
	r, err := t.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return rec, io.EOF
		}
		return rec, err
	}
	if len(r.RawSample) < 64 {
		return rec, fmt.Errorf("short net error event: %d bytes", len(r.RawSample))
	}
	if err := binary.Read(bytes.NewReader(r.RawSample), binary.LittleEndian, &rec); err != nil {
		return rec, fmt.Errorf("decode net error: %w", err)
	}
	return rec, nil
}

// SeedConnection inserts an entry into net_conn_map for a 4-tuple the kernel
// side has not seen yet — a connection that was already established when ptop
// attached, or one opened since that has neither moved a byte nor changed
// state. Uses BPF_NOEXIST: an entry the program already holds keeps everything
// it has.
//
// The entry carries no socket pointer; the program adopts the socket the first
// time the target reads or writes it, or the first time it changes state,
// matching it by this tuple (#142). Until then the row has no bytes because
// none have moved: any send or receive would have adopted it.
//
// State is the kernel numeric value (1=ESTABLISHED, ...).
func (t *NetTracer) SeedConnection(key NetConnKey, state uint32) error {
	if t == nil || t.cmap == nil {
		return errors.New("tracer not initialized")
	}
	val := NetConnVal{
		State: state,
	}
	err := t.cmap.Update(&key, &val, ebpf.UpdateNoExist)
	if err != nil && errors.Is(err, ebpf.ErrKeyExist) {
		// Already exists (from the tracepoint) — keep what's there, not an error.
		return nil
	}
	return err
}

// Stats iterates net_conn_map and returns a snapshot. Iter is safe to run
// concurrently with BPF program writes — it may skip or repeat marginal
// entries (acceptable for the UI).
func (t *NetTracer) Stats() ([]NetSnapshot, error) {
	if t == nil || t.cmap == nil {
		return nil, errors.New("tracer not initialized")
	}
	out := make([]NetSnapshot, 0, 32)
	var k NetConnKey
	var v NetConnVal
	iter := t.cmap.Iterate()
	for iter.Next(&k, &v) {
		out = append(out, NetSnapshot{
			Key:     k,
			Family:  k.Family,
			SAddr:   ipFromKey(k.SAddr, k.Family),
			DAddr:   ipFromKey(k.DAddr, k.Family),
			SPort:   k.SPort,
			DPort:   k.DPort,
			State:   v.State,
			RTTNs:   v.RTTNs,
			TxBytes: v.TxBytes,
			RxBytes: v.RxBytes,
			LastNs:  v.LastSeenNs,

			RTTMeasured: v.Flags&netFlagRTT != 0,
			Origin:      netOrigin(v.Flags),
		})
	}
	if err := iter.Err(); err != nil {
		return out, err
	}
	return out, nil
}

// DeleteConns removes entries the caller has finished with.
//
// net_conn_map has no eviction of its own: the BPF side never deletes, so a
// fixed 4096 slots fill and stay full — measured at twelve seconds under
// short-lived connections, after which the map refuses every new connection
// with -E2BIG (#133). Pruning belongs here rather than in the program because
// only userspace knows when an entry has been CONSUMED: the collector folds a
// closed connection's final bytes into its monotonic totals first, and deletes
// afterwards, so the volume survives the row (#128).
//
// A key that is already gone is not an error — something else may have removed
// it, or the entry may never have existed.
func (t *NetTracer) DeleteConns(keys []NetConnKey) error {
	if t == nil || t.cmap == nil {
		return errors.New("tracer not initialized")
	}
	for i := range keys {
		if err := t.cmap.Delete(&keys[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// InsertFailures is how many connections the kernel could not record because
// net_conn_map was full, summed over CPUs since attach.
//
// Non-zero means the axis is blind to that many connections — no row and no
// bytes, since add_bytes needs the entry. It should stay at zero now that
// closed entries are pruned; publishing it is what makes that a checkable
// claim rather than an assumption, and what keeps a saturated map from going
// quietly blind if the pruning is ever outrun (#112).
func (t *NetTracer) InsertFailures() (uint64, error) {
	if t == nil || t.statsMap == nil {
		return 0, errors.New("tracer not initialized")
	}
	var key uint32
	var perCPU []netStatsRaw
	if err := t.statsMap.Lookup(&key, &perCPU); err != nil {
		return 0, err
	}
	var total uint64
	for _, s := range perCPU {
		total += s.ConnInsertFailed
	}
	return total, nil
}

// netStatsRaw mirrors struct net_stats. Keep byte-for-byte.
type netStatsRaw struct {
	ConnInsertFailed uint64
}

// ipFromKey converts the addr bytes (already in network order) to net.IP.
// For IPv4 the bytes 0..3 contain the address; for IPv6 all 16.
func ipFromKey(b [16]byte, family uint16) net.IP {
	if family == 2 { // AF_INET
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}
	ip := make(net.IP, 16)
	copy(ip, b[:])
	return ip
}

func (t *NetTracer) Close() error {
	if t == nil {
		return nil
	}
	// Close the reader first so a blocked NextError unblocks with io.EOF.
	if t.rb != nil {
		_ = t.rb.Close()
		t.rb = nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
		t.cmap = nil
	}
	return nil
}
