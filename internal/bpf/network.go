//go:build linux && ebpf

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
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

// NetConnVal mirrors `struct net_val`. 144 bytes.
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
	TxSeq         uint32 // #236: the socket's write_seq after the last send recorded; 0 unknown
	// #236: the row's silence, kept by the program.
	LastIONs     uint64
	UnansweredNs uint64
	SendGapNs    uint64
	LastTxNs     uint64
	// #229: when the socket was last sampled (0: never), on the clock and
	// in jiffies, the round trip it read in µs (netFlagSRTT), and the bursts
	// of sends the connection made.
	SampleNs uint64
	SampleJ  uint64
	SRTTUs   uint32
	Bursts   uint32
	// #229: the rwnd chronograph at the last sample, and its growth since
	// the capture, in jiffies.
	RwndSeen uint32
	RwndJ    uint32
	// #217: the process that called connect(); 0 when it was not seen.
	TGID uint32
	_    uint32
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
	// netFlagSampled: a sample was taken, so RwndSeen is a baseline (#229).
	// netFlagSRTT: SRTTUs holds a reading.
	netFlagSampled uint32 = 8
	netFlagSRTT    uint32 = 16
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
	// TGID is the process that called connect(), and SynSentNs when; both 0
	// when the call was not seen (#217).
	TGID      uint32
	SynSentNs uint64
	// SRTTUs is the kernel's smoothed round trip at the target's last
	// sampled send or receive on the connection, or its close (#229). A
	// reading only where SRTTMeasured: none was read since the attach.
	SRTTUs       uint32
	SRTTMeasured bool
	// The time the target's data waited on the peer's window since the
	// capture, in jiffies, at the last sample (#229), with the chronograph's
	// raw value then. Sampled says a sample was taken; before one, a
	// connection whose open was seen has waited 0 and an older one has no
	// baseline. SampleNs and SampleJ date the sample, on the clock and in
	// jiffies.
	RwndJ, RwndSeen   uint32
	Sampled           bool
	SampleNs, SampleJ uint64
}

// NetTracer loads network.bpf.o, attaches the sock:inet_sock_set_state
// tracepoint plus one byte lane (see attachByteLane), and exposes Stats() to
// read the map.
type NetTracer struct {
	coll      *ebpf.Collection
	links     []link.Link
	cmap      *ebpf.Map
	statsMap  *ebpf.Map       // net_stats: what the map refused to hold (#133)
	rb        *ringbuf.Reader // #56 — net_error_events channel
	peerMap   *ebpf.Map       // peer_idle (#236)
	listenMap *ebpf.Map       // listen_eps (#236)
	healthMap *ebpf.Map       // peer_health (#229)
	acceptMap *ebpf.Map       // accept_ports (#229)
	// SeesFullQueue, SeesLate and SeesNoListener say which of what never
	// reached accept is counted (#236): each is false when its hooks did not
	// attach, and its counts are then no measurement. A gap says why.
	SeesFullQueue, SeesLate, SeesNoListener bool
	// sockLink is the socket iterator's link to the target (#229), -1 when
	// there is none; SocketsErr then says why.
	sockLink   int
	SocketsErr string
	// seeded are the listening endpoints SyncListeners wrote, so a later call
	// removes the ones gone without touching the ones the program added.
	seeded map[netListenKey]struct{}
	// ResetReasons names the kernel's reasons for a reset it sends, from its
	// BTF (enum sk_rst_reason), without the SK_RST_REASON_ prefix and in
	// lower case. Nil where tcp_send_reset carries no reason, which every
	// reset then reads as NetResetReasonUnsupported.
	ResetReasons map[uint32]string
	// ByteLane names what counts the bytes: NetByteLaneTracepoint or
	// NetByteLaneKprobe.
	ByteLane string
	// hooks names the event each loaded program hooks, by program, for
	// SkippedRuns.
	hooks map[string]string
	// Gaps say what the tracer attached and still cannot see (#210): an error
	// event that did not attach, and the kprobe byte lane, whose coverage no
	// host can prove, no more than that of the kprobes behind what never reached
	// accept (#236). The probe set reports a tracer with gaps as partial.
	Gaps []string
}

// netErrorEvents are the tp_btf programs behind the error events, and what is
// not counted without each. Refusals, resets, timeouts and the rest of a
// connection's failures need none: they are read at its CLOSE (#236).
var netErrorEvents = []struct{ prog, counts string }{
	{"handle_tcp_retransmit", "retransmits"},
	{"handle_send_reset", "resets the target sent"},
	{"handle_synack_retransmit", "SYN-ACKs its listeners repeated"},
}

// netInboundHooks are the kprobes behind what never reached accept (#236), and what
// is not counted without each. A set attaches whole or not at all: half of one would
// count IPv4 alone, or late handshakes that never complete.
var netInboundHooks = []struct {
	progs  []string
	counts string
}{
	{[]string{"handle_net_syn", "handle_net_ack", "handle_net_ack6"}, "packets a full accept queue drops"},
	{[]string{"handle_net_refused", "handle_net_refused6"}, "connects to a port nobody listens on"},
}

// ignoreResetReason makes the tracer leave tcp_send_reset's reason unread, as
// on a kernel before 6.10.
var ignoreResetReason atomic.Bool

// IgnoreResetReasonForSelftest makes every network tracer opened from now on
// read no reason from tcp_send_reset, until restore is called: the path a
// kernel before 6.10 takes, which no CI kernel has. The selftest's connfail
// case is its one caller.
func IgnoreResetReasonForSelftest() (restore func()) {
	ignoreResetReason.Store(true)
	return func() { ignoreResetReason.Store(false) }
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
	t := &NetTracer{sockLink: -1}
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
		if ev.prog == "handle_send_reset" && v.Has["reason"] && !ignoreResetReason.Load() {
			if err := spec.Variables["send_reset_has_reason"].Set(uint32(1)); err != nil {
				return nil, fmt.Errorf("set send_reset_has_reason: %w", err)
			}
			t.ResetReasons = resetReasonNames(view.btf)
		}
	}
	// Decided before the load, as above: a kprobe that would read the wrong
	// register is refused (#210).
	// kallsyms is read once, so for the byte lane's kprobes too.
	var points []attachPoint
	for _, ap := range attachPoints {
		if ap.Collector == "network" && ap.Kind == AttachKindKprobe {
			points = append(points, ap)
		}
	}
	view.readSyms(points)
	refusedInbound := make(map[int]string)
	for i, h := range netInboundHooks {
		for _, prog := range h.progs {
			ap, _ := attachPointFor(prog)
			v := view.check(ap)
			if v.Refused != "" {
				refusedInbound[i] = fmt.Sprintf("kprobe %s refused (%s)", ap.Name, v.Refused)
				break
			}
			for _, g := range v.Gaps {
				if g != inliningGap {
					t.Gaps = append(t.Gaps, fmt.Sprintf("%s, at a kprobe on %s: %s", h.counts, ap.Name, g))
				}
			}
		}
	}
	t.hooks = make(map[string]string, len(spec.Programs))
	for name, ps := range spec.Programs {
		t.hooks[name] = hookOf(ps.SectionName)
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{Cache: view.cache})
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
	t.peerMap = coll.Maps["peer_idle"]
	t.listenMap = coll.Maps["listen_eps"]
	t.healthMap = coll.Maps["peer_health"]
	t.acceptMap = coll.Maps["accept_ports"]
	if t.cmap == nil || t.peerMap == nil || t.listenMap == nil || t.healthMap == nil || t.acceptMap == nil {
		t.Close()
		return nil, errors.New("net_conn_map, peer_idle, listen_eps, peer_health or accept_ports missing")
	}

	// The socket iterator (#229) is linked to the target's process: 6.1+,
	// and pid mode. Unscoped it would walk every fd on the host. Without it
	// the windows are absent and the probe says why.
	switch {
	case target.IsCgroup():
		t.SocketsErr = "no socket windows in cgroup mode: the iterator is linked to one process"
	case target.IsTree():
		t.SocketsErr = "no socket windows in a command's tree: the iterator is linked to one process"
	default:
		if fd, err := linkTaskIter(coll.Programs["net_sock"], target.PID); err == nil {
			t.sockLink = fd
		} else if errors.Is(err, unix.E2BIG) || errors.Is(err, unix.EINVAL) {
			t.SocketsErr = "no socket windows: they need a kernel that links an iterator to one process (" + waitsSocketsMinKernel + "+)"
		} else {
			t.SocketsErr = fmt.Sprintf("no socket windows: attach the socket iterator to pid %d: %v", target.PID, err)
		}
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
		if ev.prog == "handle_synack_retransmit" {
			t.SeesLate = true
		}
		t.links = append(t.links, l)
	}

	for i, h := range netInboundHooks {
		why := refusedInbound[i]
		if why == "" {
			why = t.attachKprobes(h.progs)
		}
		if why != "" {
			t.Gaps = append(t.Gaps, fmt.Sprintf("%s, so %s are not counted", why, h.counts))
			continue
		}
		if i == 0 {
			t.SeesFullQueue = true
		} else {
			t.SeesNoListener = true
		}
		var names []string
		for _, prog := range h.progs {
			ap, _ := attachPointFor(prog)
			names = append(names, ap.Name)
		}
		t.Gaps = append(t.Gaps, fmt.Sprintf("%s are counted at kprobes on %s; %s", h.counts, strings.Join(names, ", "), inliningGap))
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

// attachKprobes attaches every one of progs, or none, and says why not.
func (t *NetTracer) attachKprobes(progs []string) string {
	var links []link.Link
	for _, prog := range progs {
		ap, _ := attachPointFor(prog)
		l, err := link.Kprobe(ap.Name, t.coll.Programs[prog], nil)
		if err != nil {
			for _, l := range links {
				_ = l.Close()
			}
			return fmt.Sprintf("kprobe %s not attached (%v)", ap.Name, err)
		}
		links = append(links, l)
	}
	t.links = append(t.links, links...)
	return ""
}

// SkippedRuns is how many runs of each of the tracer's programs the kernel
// skipped since the load, by the event the program hooks (#236): its
// recursion_misses. The kernel runs a program once per CPU at a time, and
// skips a run that finds it running there already. On 7.3 a tracepoint calls
// its callbacks without disabling preemption (include/linux/tracepoint.h):
// perf's callback, the classic tracepoint's, disables it itself, and the BPF
// one does not. So a BTF tracepoint's program can be preempted, and every
// other thread that reaches the event on that CPU meanwhile skips it: a burst
// of resets sent from many threads at once loses some (the selftest's
// connfail). Only the events that skipped a run are keys.
func (t *NetTracer) SkippedRuns() map[string]uint64 {
	if t == nil || t.coll == nil {
		return nil
	}
	var out map[string]uint64
	for name, p := range t.coll.Programs {
		st, err := p.Stats()
		if err != nil || st.RecursionMisses == 0 {
			continue
		}
		if out == nil {
			out = make(map[string]uint64)
		}
		out[t.hooks[name]] += st.RecursionMisses
	}
	return out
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
		return rec, io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	r, err := t.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return rec, io.EOF
		}
		return rec, err
	}
	if len(r.RawSample) < netErrorRecordSize {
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
			TGID:        v.TGID,
			SynSentNs:   v.SynSentNs,

			SRTTUs:       v.SRTTUs,
			SRTTMeasured: v.Flags&netFlagSRTT != 0,
			RwndJ:        v.RwndJ,
			RwndSeen:     v.RwndSeen,
			Sampled:      v.Flags&netFlagSampled != 0,
			SampleNs:     v.SampleNs,
			SampleJ:      v.SampleJ,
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

// PeerIdle reads every peer's idle histograms (#236), cumulative since the
// attach.
func (t *NetTracer) PeerIdle() ([]NetPeerIdle, error) {
	if t == nil || t.peerMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	var out []NetPeerIdle
	var k netPeerKey
	var v netPeerIdleRaw
	iter := t.peerMap.Iterate()
	for iter.Next(&k, &v) {
		out = append(out, NetPeerIdle{Family: k.Family, Addr: k.Addr, Reset: v.Reset, Answered: v.OK})
	}
	return out, iter.Err()
}

// PeerHealth reads every peer's health record (#229), cumulative since the
// attach.
func (t *NetTracer) PeerHealth() ([]NetPeerHealth, error) {
	if t == nil || t.healthMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	var out []NetPeerHealth
	var k netHealthKey
	var v netPeerHealthRaw
	iter := t.healthMap.Iterate()
	for iter.Next(&k, &v) {
		origin := NetOriginUnknown
		if k.Origin == netPeerConnected {
			origin = NetOriginConnected
		}
		out = append(out, NetPeerHealth{
			Family: k.Family, Addr: k.Addr, Origin: origin,
			Opened: v.Opened, ConnectSumNs: v.ConnectSumNs, Closed: v.Closed,
			RTTSamples: v.RTTSamples, RTTSumUs: v.RTTSumUs,
			RwndTicks: v.RwndJ, RwndConns: v.RwndConns,
			Connect: v.Connect, RTT: v.RTT, Lifetime: v.Lifetime, Bytes: v.Bytes, Requests: v.Requests,
		})
	}
	return out, iter.Err()
}

// AcceptPorts reads the connections the target accepted, by local port
// (#229), cumulative since the attach.
func (t *NetTracer) AcceptPorts() ([]NetAcceptPort, error) {
	if t == nil || t.acceptMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	var out []NetAcceptPort
	var port uint32
	var n netPortIn
	iter := t.acceptMap.Iterate()
	for iter.Next(&port, &n) {
		out = append(out, NetAcceptPort{Port: uint16(port), Accepted: n.Accepted, FullSYN: n.FullSYN, FullACK: n.FullACK,
			Late: n.Late, LateAnswered: n.LateAnswered, LateCompleted: n.LateCompleted})
	}
	return out, iter.Err()
}

// NoListener reads the connects to ports nobody listened on, in the target's
// network namespaces (#236), cumulative since the attach. unkept is those of a port
// there was no room for. known is false when they are no measurement: the hooks did
// not attach, or no namespace is known to be the target's yet.
func (t *NetTracer) NoListener() (rows []NetNoListener, unkept uint64, known bool, err error) {
	if t == nil || t.coll == nil {
		return nil, 0, false, errors.New("tracer not initialized")
	}
	if !t.SeesNoListener {
		return nil, 0, false, nil
	}
	var ns uint32
	if err := t.coll.Maps["net_netns"].NextKey(nil, &ns); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			err = nil
		}
		return nil, 0, false, err
	}
	var k netRefusedKey
	var n uint64
	iter := t.coll.Maps["no_listener"].Iterate()
	for iter.Next(&k, &n) {
		rows = append(rows, NetNoListener{Port: k.Port, Client: NodeClient(k.Client), Listened: k.Listened != 0, Count: n})
	}
	if err := iter.Err(); err != nil {
		return nil, 0, false, err
	}
	s, err := t.stats()
	return rows, s.NoListenerFull, err == nil, err
}

// WatchNetns adds a network namespace of the target's, by inode: connects to its
// closed ports are counted from then on (#236).
func (t *NetTracer) WatchNetns(netns uint32) error {
	if t == nil || t.coll == nil {
		return errors.New("tracer not initialized")
	}
	return t.coll.Maps["net_netns"].Put(netns, uint8(1))
}

// SetMachineAddrs is NodeTracer.SetMachineAddrs, for where a refused client is.
func (t *NetTracer) SetMachineAddrs(netns uint32, addrs []netip.Addr) error {
	if t == nil || t.coll == nil {
		return errors.New("tracer not initialized")
	}
	return setMachineAddrs(t.coll, "machine_addrs", netns, addrs)
}

// netPortIn mirrors struct port_in.
type netPortIn struct {
	Accepted, FullSYN, FullACK        uint64
	Late, LateAnswered, LateCompleted uint64
}

// netRefusedKey mirrors struct refused_key.
type netRefusedKey struct {
	Port             uint16
	Client, Listened uint8
}

// netNSPort mirrors struct netns_port.
type netNSPort struct{ NetNS, Port uint32 }

// netPeerConnected is health_key.origin for connections the target connected
// (NET_PEER_CONNECTED); 0 is the unknown origin.
const netPeerConnected = 1

// netHealthKey mirrors struct health_key.
type netHealthKey struct {
	Addr   [16]byte
	Family uint16
	Origin uint8
	_      uint8
}

// netPeerHealthRaw mirrors struct peer_health.
type netPeerHealthRaw struct {
	Opened       uint64
	ConnectSumNs uint64
	Closed       uint64
	RTTSamples   uint64
	RTTSumUs     uint64
	RwndJ        uint64
	RwndConns    uint64
	Connect      [NetHistBuckets]uint64
	RTT          [NetHistBuckets]uint64
	Lifetime     [NetHistBuckets]uint64
	Bytes        [NetHistBuckets]uint64
	Requests     [NetHistBuckets]uint64
}

// netPeerKey mirrors struct peer_key.
type netPeerKey struct {
	Addr   [16]byte
	Family uint16
	_      uint16
}

// netPeerIdleRaw mirrors struct peer_idle.
type netPeerIdleRaw struct {
	Reset [NetIdleBuckets]uint64
	OK    [NetIdleBuckets]uint64
}

// netListenKey mirrors struct listen_key.
type netListenKey struct {
	NetNS  uint32
	Family uint16
	Port   uint16
	Addr   [16]byte
}

// SyncListeners makes the target's listening endpoints the program knows of
// those in eps, in the network namespace netns (#236): the program counts a
// SYN-ACK a listener repeats only when the listener is the target's. It knows
// the ones the target listen()ed on while watched already, and adds and
// removes those itself. These are the rest: endpoints that were listening
// before the capture, found in the target's fds. One this call wrote before
// and eps no longer has is removed; one the program wrote is left alone.
func (t *NetTracer) SyncListeners(netns uint32, eps []NetListenEndpoint) error {
	if t == nil || t.listenMap == nil {
		return errors.New("tracer not initialized")
	}
	now := make(map[netListenKey]struct{}, len(eps))
	one := uint8(1)
	var firstErr error
	for _, ep := range eps {
		k := netListenKey{NetNS: netns, Family: ep.Family, Port: ep.Port, Addr: ep.Addr}
		now[k] = struct{}{}
		if _, ok := t.seeded[k]; ok {
			continue
		}
		if err := t.listenMap.Update(&k, &one, ebpf.UpdateAny); err != nil && firstErr == nil {
			firstErr = err
			continue
		}
		// A port the target has listened on stays one after it closes (#236).
		if err := t.coll.Maps["listened"].Put(netNSPort{netns, uint32(ep.Port)}, one); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for k := range t.seeded {
		if _, ok := now[k]; ok {
			continue
		}
		if err := t.listenMap.Delete(&k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	t.seeded = now
	return firstErr
}

// PeerIdleLost is how many idle samples the program had no room for in
// peer_idle, summed over CPUs since attach.
func (t *NetTracer) PeerIdleLost() (uint64, error) {
	s, err := t.stats()
	return s.PeerIdleFull, err
}

// PeerHealthLost is how many samples the program had no room for in
// peer_health, and accepts in accept_ports, summed over CPUs since attach
// (#229).
func (t *NetTracer) PeerHealthLost() (health, accepts uint64, err error) {
	s, err := t.stats()
	return s.PeerHealthFull, s.AcceptPortsFull, err
}

// InboundLost is how much of what never reached accept is of a port accept_ports
// had no room for, summed over CPUs since attach (#236).
func (t *NetTracer) InboundLost() (uint64, error) {
	s, err := t.stats()
	return s.InboundFull, err
}

func (t *NetTracer) stats() (netStatsRaw, error) {
	var sum netStatsRaw
	if t == nil || t.statsMap == nil {
		return sum, errors.New("tracer not initialized")
	}
	var key uint32
	var perCPU []netStatsRaw
	if err := t.statsMap.Lookup(&key, &perCPU); err != nil {
		return sum, err
	}
	for _, s := range perCPU {
		sum.ConnInsertFailed += s.ConnInsertFailed
		sum.PeerIdleFull += s.PeerIdleFull
		sum.PeerHealthFull += s.PeerHealthFull
		sum.AcceptPortsFull += s.AcceptPortsFull
		sum.InboundFull += s.InboundFull
		sum.NoListenerFull += s.NoListenerFull
	}
	return sum, nil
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
	s, err := t.stats()
	return s.ConnInsertFailed, err
}

// netStatsRaw mirrors struct net_stats. Keep byte-for-byte.
type netStatsRaw struct {
	ConnInsertFailed uint64
	PeerIdleFull     uint64
	PeerHealthFull   uint64
	AcceptPortsFull  uint64
	InboundFull      uint64
	NoListenerFull   uint64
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
		_ = t.rb.Close() // and kept: its reader may be between two records
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.sockLink >= 0 {
		_ = unix.Close(t.sockLink)
		t.sockLink = -1
	}
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
		t.cmap = nil
	}
	return nil
}

// Sockets runs the socket iterator once (#229): every TCP connection the
// target holds an fd to, one record a socket. An error, SocketsErr, when the
// tracer has no iterator.
func (t *NetTracer) Sockets() ([]NetSock, error) {
	if t == nil || t.sockLink < 0 {
		if t == nil {
			return nil, errors.New("tracer not initialized")
		}
		return nil, errors.New(t.SocketsErr)
	}
	rc, err := openIterLink(t.sockLink)
	if err != nil {
		return nil, fmt.Errorf("open socket iterator: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read socket iterator: %w", err)
	}
	socks, err := decodeRecords[NetSock](data, "socket")
	if err != nil {
		return nil, err
	}
	// A socket two fds hold is one connection.
	seen := make(map[uint64]struct{}, len(socks))
	out := socks[:0]
	for _, s := range socks {
		if _, dup := seen[s.Ino]; dup {
			continue
		}
		seen[s.Ino] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}
