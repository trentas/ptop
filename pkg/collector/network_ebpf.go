//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
)

// NetworkEBPFCollector combines:
//
//   - tracepoint sock:inet_sock_set_state — every state transition: the
//     connection's lifecycle and its handshake RTT (SYN_SENT → ESTABLISHED).
//
//   - one byte lane — the sock_{send,recv}_length tracepoints where the kernel
//     has them, kprobes on tcp_sendmsg/tcp_cleanup_rbuf otherwise.
//
//   - a connection's failure where it reaches CLOSE, from the errno the
//     kernel recorded on the socket, and tp_btf events for a retransmit, a
//     reset the target sent and a SYN-ACK its listener repeated (#56, #236),
//     delivered per event via a ring buffer. Each peer's idle histograms
//     ride the throughput sample.
//
// Which sockets are the target's is decided in the kernel, by evidence rather
// than by whichever task a softirq interrupted (#135): the target connected
// it, moved bytes on it, closed it, or it matches a row seeded from the
// target's own fds. network.bpf.c has the whole argument and the
// measurements. The kernel also says who opened a connection it saw open
// (#195): connected, from the connect(), or accepted, from a passive open's
// handshake completing. A connection older than the capture gets its origin
// from the bootstrap, when it sits on one of the target's listening endpoints
// (listensOn).
//
// Publishes []NetConn every 500ms, plus a NetError per error event. Connections
// opened before the attach are seeded from /proc (bootstrapFromProc) and adopted
// by the kernel side on their first byte or transition, so their bytes are
// counted from the attach on (#142).
type NetworkEBPFCollector struct {
	tracer   *bpf.NetTracer
	pid      int
	resolver *SocketResolver
	ch       chan interface{}
	stop     chan struct{}

	// tput accumulates the target's monotonic byte totals across every
	// connection the map holds, closed ones included (#128). publishLoop-only.
	tput netAccumulator
	// caveat is what this probe could not see, decided by the first bootstrap
	// (#140). Written in start, before Start returns, and read after it.
	caveat string
	// preexisting holds the connections the first bootstrap found: open before
	// the capture (#142). Kept here rather than as a flag in the kernel row
	// because the kernel may adopt the socket — on its first byte after the
	// attach — before the seed gets to write that row, and setting a flag on
	// an existing row would race the kernel's own byte counters. Written in
	// start; read and pruned by publishLoop.
	preexisting map[bpf.NetConnKey]struct{}
	// onListener holds the connections a bootstrap found on one of the
	// target's listening endpoints: accepted ones (#195). The kernel names
	// those itself when it saw the passive open and the target has touched
	// the socket since. This covers the rest: one accepted before the attach,
	// and one the target has not read, written or closed yet. Kept here for
	// the same reason as preexisting, and written and pruned alike, except
	// that the rescans add to it too.
	onListener map[bpf.NetConnKey]struct{}
	// tick measures the kernel's tick from the (jiffies, clock) pairs the
	// samples and the socket iterator carry (#229). publishLoop-only.
	tick jiffyClock
	// names is what the target's processes resolved, from the dns collector
	// (#217); nil when it does not run. labels holds each connection's once it
	// is known, as it was at the connect. publishLoop-only.
	names  *connNames
	labels map[bpf.NetConnKey]connLabel
}

type connLabel struct {
	synNs uint64
	names []string
	state string
}

// label is the names of the connection a row is of.
func (c *NetworkEBPFCollector) label(s *bpf.NetSnapshot) ([]string, string) {
	if s.Origin != bpf.NetOriginConnected || s.SynSentNs == 0 {
		return nil, ConnNameUnknown
	}
	if l, ok := c.labels[s.Key]; ok && l.synNs == s.SynSentNs {
		return l.names, l.state
	}
	names, state := c.names.of(s.TGID, dnsAddr(s.Family, s.Key.DAddr), s.SynSentNs)
	if state != ConnNameUnknown {
		if c.labels == nil {
			c.labels = make(map[bpf.NetConnKey]connLabel)
		}
		c.labels[s.Key] = connLabel{s.SynSentNs, names, state}
	}
	return names, state
}

// namePeers puts on each peer what the target resolved to its address.
func (c *NetworkEBPFCollector) namePeers(peers []PeerHealth) {
	want := make(map[netip.Addr]struct{}, len(peers))
	for i := range peers {
		if a, err := netip.ParseAddr(peers[i].Peer); err == nil {
			want[a.Unmap()] = struct{}{}
		}
	}
	names := c.names.peers(want)
	for i := range peers {
		if a, err := netip.ParseAddr(peers[i].Peer); err == nil {
			l := names[a.Unmap()]
			peers[i].Names, peers[i].TotalNames = l[:min(len(l), connNamesMost)], len(l)
		}
	}
}

// Caveat reports what an ACTIVE network probe could not see — pre-existing
// connections it failed to seed — or "" when there is nothing to qualify.
func (c *NetworkEBPFCollector) Caveat() string { return c.caveat }

// CoverageGaps reports what the tracer attached and cannot see (#210): an
// error event that did not attach, the kprobe byte lane, and the kprobes behind
// what never reached accept (#236), which no kernel is without.
func (c *NetworkEBPFCollector) CoverageGaps() []string {
	if c.tracer == nil {
		return nil
	}
	return c.tracer.Gaps
}

func NewNetworkEBPFCollector() *NetworkEBPFCollector {
	return &NetworkEBPFCollector{
		// Buffered for the snapshot ticker plus bursty per-event net errors
		// (matches the heap collector's depth); both senders drop on overflow.
		ch:       make(chan interface{}, 64),
		stop:     make(chan struct{}),
		resolver: NewSocketResolver(),
	}
}

func (c *NetworkEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid), pid) }

// StartCgroup tracks connections across a whole cgroup subtree instead of one
// pid (#94). Implements CgroupTargeter.
//
// The /proc bootstrap is skipped (it needs a pid), so connections that already
// existed when ptop attached only appear once they show some activity. New
// connections are tracked normally.
func (c *NetworkEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec), 0)
}

func (c *NetworkEBPFCollector) start(t bpf.Target, pid int) error {
	tracer, err := bpf.OpenNetTracer(t)
	if err != nil {
		return fmt.Errorf("network eBPF: %w", err)
	}
	c.tracer = tracer
	c.pid = pid
	// Every counter in the map starts at zero after this instant, so the
	// accumulator's first interval runs from here.
	c.tput.at = time.Now()
	// Synchronous bootstrap: populates the map with TCP connections that
	// already exist in /proc/<pid>/net/tcp{,6} before the first snapshot.
	// Without this, a process holding idle keep-alive connections looks like it
	// talks to nobody until one of them moves a byte or changes state.
	// The tables are the TARGET's — ptop may live in another network namespace,
	// where its own /proc/net/tcp holds none of the target's sockets (#140).
	c.resolver.ForPID(pid)
	c.watchMachineAddrs()
	if pid > 0 {
		if ns, err := netnsInode(pid); err == nil {
			_ = tracer.WatchNetns(ns)
		}
		c.caveat = c.bootstrapFromProc(true).caveat(pid)
	} else {
		c.caveat = cgroupSeedCaveat
	}
	for _, s := range []string{tracer.SocketsErr, backlogCaveat(tracer.ByteLane)} {
		if s != "" && c.caveat != "" {
			c.caveat += "; "
		}
		c.caveat += s
	}
	go c.publishLoop()
	// Drain net-error events. tracer is passed explicitly (not read from the
	// field) so Stop()'s `c.tracer = nil` can't race this goroutine; Close()
	// shuts the ring-buffer reader, unblocking NextError with io.EOF.
	go c.readLoop(tracer)
	return nil
}

// syncListeners hands the program the target's listening endpoints (#236). A
// SYN-ACK a listener repeats is counted only for the target's listeners: the
// program knows the ones listen()ed on while it watched, and these are the
// rest. In the target's network namespace, so another pod's listener on the
// same port is not the target's.
func (c *NetworkEBPFCollector) syncListeners(listeners []netEndpoint, atAttach bool) {
	ns, err := netnsInode(c.pid)
	if err != nil {
		return
	}
	eps := make([]bpf.NetListenEndpoint, 0, len(listeners))
	for _, l := range listeners {
		eps = append(eps, bpf.NetListenEndpoint{Family: l.family, Addr: l.addr, Port: l.port})
	}
	if err := c.tracer.SyncListeners(ns, eps); err != nil && atAttach {
		fmt.Fprintf(os.Stderr, "network: seeding the target's listeners: %v\n", err)
	}
}

// watchMachineAddrs tells the program which addresses are the machine's, so that a
// refused client at one of them is on it (#236). Those of pid 1's network
// namespace. Unread, where a client is stays unknown.
func (c *NetworkEBPFCollector) watchMachineAddrs() {
	ns, err := netnsInode(1)
	var addrs []netip.Addr
	if err == nil {
		if addrs, err = readLocalAddresses(1); err != nil {
			addrs = nil
		}
	}
	_ = c.tracer.SetMachineAddrs(ns, addrs)
}

// netnsInode is the inode of the target's network namespace, which the kernel
// names a socket's namespace by (ns.inum).
func netnsInode(pid int) (uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/ns/net", pid), &st); err != nil {
		return 0, err
	}
	return uint32(st.Ino), nil
}

func (c *NetworkEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *NetworkEBPFCollector) Subscribe() <-chan interface{} {
	return c.ch
}

func (c *NetworkEBPFCollector) publishLoop() {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	// Re-seed every 5s to catch connections opened since the attach that have
	// neither moved a byte nor changed state — an accepted connection waiting
	// for its first request — so fan_out counts them before they do.
	const reseedEvery = 10 // 10 × 500ms = 5s
	const addrsEvery = 60  // 30s: an address the machine takes in between reads as elsewhere
	tick := 0
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			tick++
			if tick%reseedEvery == 0 {
				c.bootstrapFromProc(false)
			}
			if tick%addrsEvery == 0 {
				c.watchMachineAddrs()
			}
			conns, tput := c.snapshot()
			publish(c.ch, conns)
			publish(c.ch, tput)
		}
	}
}

// readLoop drains the net-error ring buffer, decoding each record into a
// NetError and publishing it on the shared channel. It exits on io.EOF (the
// tracer was closed). A garbled record is logged-by-skip — the stream
// continues. Sends are non-blocking: under backpressure errors are dropped,
// consistent with every other collector.
func (c *NetworkEBPFCollector) readLoop(tracer *bpf.NetTracer) {
	if tracer == nil {
		return
	}
	for {
		rec, err := tracer.NextError()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			continue // transient (short/garbled record) — keep reading
		}
		e := decodeNetError(time.Now(), rec, tracer.ResetReasons)
		// A connect refused at once is here before the answer that named it.
		c.names.wait(rec.SynSentNs)
		e.Names, e.NameState = c.names.of(rec.TGID, dnsAddr(rec.Key.Family, rec.Key.DAddr), rec.SynSentNs)
		publish(c.ch, e)
	}
}

// bootstrapFromProc enumerates /proc/<pid>/fd/, identifies the process's
// socket FDs, resolves their inodes in the target's /proc/<pid>/net/tcp{,6}
// (SocketResolver, #140) and seeds the eBPF net_conn_map with BPF_NOEXIST —
// existing entries are preserved with their real state/RTT/bytes. It returns
// what it managed, which the first call turns into the probe's caveat.
//
// A seeded row has no socket pointer, so it holds no bytes until the kernel
// side adopts the socket — on its first send or receive, or its first state
// change, by matching this 4-tuple (#142). That leaves no gap: a seeded row
// with zero bytes is a connection the target did not use while watched.
//
// Listeners are not seeded: they are not connections (#195). Each connection
// on one of their endpoints goes into onListener, which makes it accepted.
//
// atAttach records what this call finds as open before the capture. Only the
// first call can say that; a later one finds connections opened since.
func (c *NetworkEBPFCollector) bootstrapFromProc(atAttach bool) seedReport {
	var rep seedReport
	if c.tracer == nil || c.pid <= 0 {
		return rep
	}
	infos, sockets, resolved, err := targetSockets(c.pid, c.resolver)
	if err != nil {
		rep.fdErr = err
		return rep
	}
	rep.sockets, rep.resolved = sockets, resolved
	var conns []SocketInfo
	var listeners []netEndpoint
	for _, info := range infos {
		if info.Family != "TCP" || info.StateNum == 0 {
			continue
		}
		// A listener is not a connection and gets no row (#195). It is what
		// names the connections it accepted, below.
		if info.StateNum == tcpStateLISTEN {
			listeners = append(listeners, netEndpoint{family: info.AF, addr: info.SAddr, port: info.SPort})
			continue
		}
		conns = append(conns, info)
	}
	c.syncListeners(listeners, atAttach)
	for _, info := range conns {
		key := bpf.NetConnKey{
			DAddr:  info.DAddr,
			SAddr:  info.SAddr,
			DPort:  info.DPort,
			SPort:  info.SPort,
			Family: info.AF,
		}
		// Whether or not the program already holds the row: an accept it
		// saw says the same thing, and one before the attach it could not.
		if listensOn(listeners, netEndpoint{family: info.AF, addr: info.SAddr, port: info.SPort}) {
			if c.onListener == nil {
				c.onListener = make(map[bpf.NetConnKey]struct{})
			}
			c.onListener[key] = struct{}{}
		}
		if c.tracer.SeedConnection(key, info.StateNum) != nil || !atAttach {
			continue
		}
		if c.preexisting == nil {
			c.preexisting = make(map[bpf.NetConnKey]struct{})
		}
		c.preexisting[key] = struct{}{}
	}
	return rep
}

// snapshot returns the ACTIVE connections and the target's cumulative volume.
//
// The two come from one read of the map on purpose. The list drops closed
// connections, which is right — the panel is called Active Connections — but
// their bytes must not drop with them, and by the time a caller has the list
// they are gone. So the accumulator is fed here, from every entry the map
// holds, before the filter (#128).
func (c *NetworkEBPFCollector) snapshot() ([]NetConn, NetThroughputSample) {
	if c.tracer == nil {
		return nil, NetThroughputSample{}
	}
	snaps, err := c.tracer.Stats()
	nowNs := monotonicNs()
	if err != nil {
		return nil, NetThroughputSample{}
	}
	// Read after the rows: a sample the program takes in between is in the
	// iterator's chronograph and not yet in the row, which netWindowsOf adds.
	var socks map[bpf.NetConnKey]*bpf.NetSock
	if list, err := c.tracer.Sockets(); err == nil && len(list) > 0 {
		socks = make(map[bpf.NetConnKey]*bpf.NetSock, len(list))
		for i := range list {
			socks[list[i].Key] = &list[i]
		}
		last := list[len(list)-1]
		c.tick.observe(last.Jiffies, time.Unix(0, int64(last.KtimeNs)))
	}
	// The latest sample's pair, for a capture with no iterator.
	var latest *bpf.NetSnapshot
	for i := range snaps {
		if snaps[i].Sampled && (latest == nil || snaps[i].SampleNs > latest.SampleNs) {
			latest = &snaps[i]
		}
	}
	if latest != nil {
		c.tick.observe(latest.SampleJ, time.Unix(0, int64(latest.SampleNs)))
	}
	tickNs := c.tick.ns

	readings := make([]netByteReading, 0, len(snaps))
	var spent []bpf.NetConnKey
	for _, s := range snaps {
		readings = append(readings, netByteReading{
			Key: netTupleKey(s.SAddr.String(), s.SPort, s.DAddr.String(), s.DPort),
			Tx:  s.TxBytes, Rx: s.RxBytes,
		})
		if s.State == tcpStateCLOSE {
			spent = append(spent, s.Key)
			// The tuple is free for a new connection, which is not pre-existing
			// and has its own origin.
			delete(c.preexisting, s.Key)
			delete(c.onListener, s.Key)
			delete(c.labels, s.Key)
		}
	}
	tput := c.tput.observe(readings, time.Now())

	// Prune AFTER accumulating, never before (#133).
	//
	// The kernel never deletes from net_conn_map, so its 4096 slots fill and
	// stay full — measured at twelve seconds under short-lived connections,
	// after which every new connection is refused with -E2BIG and simply does
	// not exist for ptop. Pruning has to happen here rather than in the BPF
	// program because only this side knows when an entry has been CONSUMED.
	//
	// A closed connection is consumed exactly once: its final bytes went into
	// the monotonic totals on the line above, which is what lets the row go
	// without the volume going with it (#128). That ordering is the whole
	// design — deleting in the program at TCP_CLOSE, the obvious fix, would
	// throw those bytes away before anyone read them.
	//
	// Only TCP_CLOSE, which is terminal: sock_to_key is deleted at that
	// transition too, so no further byte can be attributed to the entry.
	if len(spent) > 0 {
		if err := c.tracer.DeleteConns(spent); err != nil {
			fmt.Fprintf(os.Stderr, "network: pruning closed connections: %v\n", err)
		}
	}
	if n, err := c.tracer.InsertFailures(); err == nil {
		tput.DroppedConnections = n
	}
	if raw, err := c.tracer.PeerIdle(); err == nil {
		tput.PeerIdle = peerIdle(raw)
	}
	tput.SkippedRuns = c.tracer.SkippedRuns()
	if n, err := c.tracer.PeerIdleLost(); err == nil {
		tput.PeerIdleLost = n
	}
	if raw, err := c.tracer.PeerHealth(); err == nil {
		tput.PeerHealth = peerHealth(raw)
		c.namePeers(tput.PeerHealth)
	}
	if raw, err := c.tracer.AcceptPorts(); err == nil {
		tput.AcceptPorts = acceptPorts(raw, c.tracer.SeesFullQueue, c.tracer.SeesLate)
	}
	if n, err := c.tracer.InboundLost(); err == nil {
		tput.InboundLost = n
	}
	if raw, unkept, known, err := c.tracer.NoListener(); err == nil && known {
		tput.NoListener = noListener(raw, unkept)
	}
	if h, a, err := c.tracer.PeerHealthLost(); err == nil {
		tput.PeerHealthLost, tput.AcceptPortsLost = h, a
	}
	tput.TickNs = tickNs

	// Most recent activity first, so rows do not jump around in the terminal.
	// Sorted before conversion: NetConn has no timestamp to sort on, and
	// sorting the converted list by the source's indices (as this once did)
	// compares entries that no longer line up once CLOSE rows are skipped.
	sort.SliceStable(snaps, func(i, j int) bool { return snaps[i].LastNs > snaps[j].LastNs })
	out := make([]NetConn, 0, len(snaps))
	for i := range snaps {
		s := snaps[i]
		_, pre := c.preexisting[s.Key]
		_, onListener := c.onListener[s.Key]
		if nc, ok := netConnFromRow(s, pre, onListener, socks[s.Key], tickNs, nowNs); ok {
			nc.Names, nc.NameState = c.label(&s)
			out = append(out, nc)
		}
	}
	return out, tput
}
