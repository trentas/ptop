//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// DBClientTracer loads dbclient.bpf.o: how long the target's databases take to answer (#230).
type DBClientTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	conns []dbConn
	socks []uint64
}

// OpenDBClientTracer follows the connections of target's to databases, and to config's.
func OpenDBClientTracer(target Target, config []DBPeerConfig) (*DBClientTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	view, err := loadKernelView(nil)
	if err != nil {
		return nil, err
	}
	for _, program := range []string{"handle_db_send", "handle_db_read"} {
		ap, _ := attachPointFor(program)
		if v := view.check(ap); v.Refused != "" {
			return nil, fmt.Errorf("dbclient: %s: %s", v.Point(), v.Refused)
		}
	}
	spec, _, err := loadCollectionSpec(dbClientBPFObj, "dbclient")
	if err != nil {
		return nil, err
	}
	if len(config) > 0 {
		if err := spec.Variables["configured"].Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("dbclient: %w", err)
		}
	}
	t := &DBClientTracer{}
	if t.coll, err = newTargetCollection(spec, target, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, kprobeLoadError("load dbclient collection", err)
	}
	fail := func(err error) (*DBClientTracer, error) {
		t.Close()
		return nil, err
	}
	for _, c := range config {
		if err := t.coll.Maps["db_config"].Put(c.key(), uint32(c.Kind)); err != nil {
			return fail(fmt.Errorf("dbclient: --db-peer: %w", err))
		}
	}
	if err := t.setTick(); err != nil {
		return fail(fmt.Errorf("dbclient: the kernel's tick: %w", err))
	}
	tf, err := resolveTarget(target)
	if err != nil {
		return fail(err)
	}
	if err := writeTargetFilter(t.coll, t.coll.Maps["db_target_pid"], tf); err != nil {
		return fail(fmt.Errorf("set db_target_pid: %w", err))
	}
	// The send goes last: a connection is followed from it, and is taken out at its close.
	l, err := link.Tracepoint("sock", "inet_sock_set_state", t.coll.Programs["handle_db_state"], nil)
	if err != nil {
		return fail(fmt.Errorf("attach sock/inet_sock_set_state: %w", err))
	}
	t.links = append(t.links, l)
	if l, err = link.AttachTracing(link.TracingOptions{Program: t.coll.Programs["handle_db_read"]}); err != nil {
		return fail(fmt.Errorf("attach tcp/tcp_rcv_space_adjust: %w", err))
	}
	t.links = append(t.links, l)
	if l, err = link.Kprobe("tcp_sendmsg", t.coll.Programs["handle_db_send"], nil); err != nil {
		return fail(fmt.Errorf("attach kprobe/tcp_sendmsg: %w", err))
	}
	t.links = append(t.links, l)
	return t, nil
}

type dbClock struct{ Ns, Jiffies, TickNs uint64 }

// dbTickSpan is how long the tick is measured over: from one's edge to another's, which are
// each known to a few µs.
const dbTickSpan = 20 * time.Millisecond

// setTick measures the kernel's tick, as no program can read CONFIG_HZ, and tells the
// program.
func (t *DBClientTracer) setTick() error {
	clock := t.coll.Maps["db_clock"]
	c, err := readTick(t.coll.Programs["read_db_clock"], clock)
	if err != nil {
		return err
	}
	return clock.Put(uint32(0), c)
}

// readTick measures the tick with a program that writes both clocks to a map.
func readTick(prog *ebpf.Program, clock *ebpf.Map) (dbClock, error) {
	in := make([]byte, 64)
	read := func() (c dbClock, err error) {
		if _, _, err = prog.Test(in); err != nil {
			return c, err
		}
		return c, clock.Lookup(uint32(0), &c)
	}
	edge := func() (dbClock, error) {
		first, err := read()
		for end := time.Now().Add(time.Second); err == nil; {
			var c dbClock
			if c, err = read(); err == nil && c.Jiffies != first.Jiffies {
				return c, nil
			}
			if time.Now().After(end) {
				return c, errors.New("it did not move in a second")
			}
		}
		return dbClock{}, err
	}
	a, err := edge()
	if err != nil {
		return a, err
	}
	time.Sleep(dbTickSpan)
	b, err := edge()
	if err != nil {
		return b, err
	}
	b.TickNs = (b.Ns - a.Ns) / (b.Jiffies - a.Jiffies)
	return b, nil
}

// CoverageGaps is what the probe can miss by where it is attached.
func (t *DBClientTracer) CoverageGaps() []string {
	return []string{"a request is timed from a kprobe on tcp_sendmsg; " + inliningGap}
}

// Peers reads the counts since the attach.
func (t *DBClientTracer) Peers() ([]DBPeer, DBLost, error) {
	var out []DBPeer
	var lost DBLost
	var k dbPeerKey
	var v DBCounts
	it := t.coll.Maps["db_peers"].Iterate()
	for it.Next(&k, &v) {
		out = append(out, DBPeer{Addr: k.addr(), Port: k.Port, Kind: DBKind(k.Kind), By: DBKnownBy(k.By), DBCounts: v})
	}
	err := errors.Join(it.Err(),
		t.coll.Maps["db_lost"].Lookup(uint32(0), &lost.Connections),
		t.coll.Maps["db_lost"].Lookup(uint32(1), &lost.PeerConnections))
	for _, p := range t.coll.Programs {
		if st, err := p.Stats(); err == nil {
			lost.SkippedRuns += st.RecursionMisses
		}
	}
	return out, lost, err
}

// Connections reads the connections that are open.
func (t *DBClientTracer) Connections() ([]DBConnection, error) {
	m := t.coll.Maps["db_conns"]
	if n := int(m.MaxEntries()); len(t.conns) < n {
		t.conns, t.socks = make([]dbConn, n), make([]uint64, n)
	}
	var at ebpf.MapBatchCursor
	n, err := m.BatchLookup(&at, t.socks, t.conns, nil)
	if errors.Is(err, ebpf.ErrKeyNotExist) { // which is: that was all
		err = nil
	}
	var out []DBConnection
	for _, c := range t.conns[:n] {
		if c.Peer.Kind != 0 {
			out = append(out, DBConnection{Addr: c.Peer.addr(), Port: c.Peer.Port, Kind: DBKind(c.Peer.Kind), By: DBKnownBy(c.Peer.By),
				Waiting: c.Sends > 0, SinceNs: c.LastNs})
		}
	}
	return out, err
}

// Now is the clock of DBConnection.SinceNs.
func (t *DBClientTracer) Now() (uint64, error) { return monotonicNanos() }

// RunTime is what the programs ran for, and how often, while the kernel timed them
// (CountRunTime).
func (t *DBClientTracer) RunTime() (time.Duration, uint64) { return runTime(t.coll) }

func runTime(coll *ebpf.Collection) (ran time.Duration, runs uint64) {
	for _, p := range coll.Programs {
		if st, err := p.Stats(); err == nil {
			ran, runs = ran+st.Runtime, runs+st.RunCount
		}
	}
	return ran, runs
}

// MapBytes is the kernel memory the maps are charged.
func (t *DBClientTracer) MapBytes() uint64 { return memlock(t.coll) }

func (t *DBClientTracer) Close() error {
	if t == nil {
		return nil
	}
	var errs error
	for i := len(t.links) - 1; i >= 0; i-- {
		errs = errors.Join(errs, t.links[i].Close())
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
	}
	return errs
}
