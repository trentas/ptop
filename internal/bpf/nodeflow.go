//go:build linux && ebpf

package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// nodeFlows is node mode's account of who talks to whom (#222): a collection of its own,
// which a kernel can refuse alone.
type nodeFlows struct {
	coll *ebpf.Collection

	mu       sync.Mutex // the budget detaches while ptop reads
	attached bool
	book     flowBook
	kept     flowRows // counted, and in no answer yet
	last     uint64   // the first interval that had not ended at the last reading
	lostSeen uint64
	nat      link.Link // nil: not attached
	natWhy   string    // translations may be missed, for good
	every    time.Duration
}

const (
	nodeFlowsWithout = "no connection's bytes are counted, nor its peer"
	flowNATModule    = "nf_conntrack"
	// flowNATWait is NAT_WAIT_NS: how long a connect can take to be established.
	flowNATWait = 130 * time.Second
	// nodeFlowTripNs is what a run costs past its timed mean, as nodeSyscallTripNs.
	nodeFlowTripNs = 8
	// nodeFlowNATTripNs is the kprobe's. By the difference it is about 50, and the rounds
	// differ by more (bench/results).
	nodeFlowNATTripNs = 60
)

var nodeFlowRows, nodeFlowRest atomic.Uint32

// NodeFlowRowsForSelftest makes the next tracers' tables hold that many flows, and that
// many cgroups past them. The returned func undoes it.
func NodeFlowRowsForSelftest(flows, rest uint32) func() {
	nodeFlowRows.Store(flows)
	nodeFlowRest.Store(rest)
	return func() { nodeFlowRows.Store(0); nodeFlowRest.Store(0) }
}

func openNodeFlows(view kernelView, every time.Duration) (*nodeFlows, error) {
	spec, _, err := loadCollectionSpec(nodeFlowBPFObj, "node flows")
	if err != nil {
		return nil, err
	}
	ap, _ := attachPointFor("handle_node_flow")
	if v := view.check(ap); v.Refused != "" {
		return nil, fmt.Errorf("%s: %s", v.Point(), v.Refused)
	}
	if err := spec.Variables["agg_interval_ns"].Set(uint64(every)); err != nil {
		return nil, fmt.Errorf("set agg_interval_ns: %w", err)
	}
	if n := nodeFlowRows.Load(); n != 0 {
		spec.Maps["flow_rows"].MaxEntries, spec.Maps["flow_rest"].MaxEntries = n, nodeFlowRest.Load()
	}
	f := &nodeFlows{every: every, book: flowBook{conns: map[flowConnID]*flowConn{}}, kept: flowRows{}}
	if f.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return f, nil
}

// flowTuplesAt is where nf_conn has its two tuples, by whoever has the type: the kernel,
// or the module.
func flowTuplesAt(view kernelView) (uint32, error) {
	find := func(spec *btf.Spec) (uint32, error) {
		var conn, hash *btf.Struct
		if err := errors.Join(spec.TypeByName("nf_conn", &conn), spec.TypeByName("nf_conntrack_tuple_hash", &hash)); err != nil {
			return 0, err
		}
		for _, m := range hash.Members {
			if m.Name == "tuple" && (m.Offset != 16*8 || hash.Size != 56) {
				return 0, errors.New("nf_conntrack_tuple_hash is not as the program reads it")
			}
		}
		for _, m := range conn.Members {
			if m.Name == "tuplehash" {
				return m.Offset.Bytes(), nil
			}
		}
		return 0, errors.New("nf_conn has no tuplehash")
	}
	at, err := find(view.btf)
	if err == nil {
		return at, nil
	}
	if mod, err := view.moduleTypes(flowNATModule); err == nil {
		return find(mod)
	}
	return 0, err
}

// attachNAT sees to the translations, or says why they may be missed. A kernel whose
// conntrack is not loaded makes none. The caller holds mu.
func (f *nodeFlows) attachNAT() {
	if f.nat != nil || f.natWhy != "" {
		return
	}
	told := func(yes uint32) { _ = f.coll.Variables["nat_told"].Set(yes) }
	ap, _ := attachPointFor("handle_node_flow_nat")
	if _, err := os.Stat("/sys/module/" + flowNATModule); err != nil {
		if syms, err := readSymbol(ap.Name); err == nil && !syms { // nor is it built in
			told(1)
			return
		}
	}
	view, err := loadKernelView([]attachPoint{ap})
	if err == nil {
		if v := view.check(ap); v.Refused != "" {
			err = errors.New(v.Refused)
		}
	}
	if err == nil {
		var at uint32
		if at, err = flowTuplesAt(view); err == nil {
			err = f.coll.Variables["tuples_at"].Set(at)
		}
	}
	if err == nil {
		f.nat, err = link.Kprobe(ap.Name, f.coll.Programs[ap.Program], nil)
	}
	if err != nil {
		f.natWhy = fmt.Sprintf("kprobe %s not attached (%v): where a connection to a Service's address goes is not known", ap.Name, err)
		told(0)
		return
	}
	// One on its way may have been translated already.
	_ = f.coll.Variables["nat_blind"].Set(bootNs() + uint64(flowNATWait))
	told(1)
}

// readSymbol reports whether the kernel has a function.
func readSymbol(name string) (bool, error) {
	file, err := os.Open(kallsymsPath)
	if err != nil {
		return false, err
	}
	defer file.Close()
	syms, err := readKallsyms(file, map[string]bool{name: true})
	return err == nil && syms[name] != nil && syms[name].plain, err
}

func bootNs() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return uint64(ts.Nano())
}

// attach begins an account: what was open while nobody watched is taken as it is now.
func (f *nodeFlows) attach() (link.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, name := range []string{"flow_conns", "flow_ended", "flow_nat", "flow_asked", "flow_connects", "flow_listening"} {
		if err := clearMap(f.coll.Maps[name]); err != nil {
			return nil, fmt.Errorf("clear %s: %w", name, err)
		}
	}
	clear(f.book.conns)
	for _, name := range []string{"walked", "walked_at"} {
		if err := f.coll.Variables[name].Set(uint32(0)); err != nil {
			return nil, err
		}
	}
	f.attachNAT()
	l, err := link.AttachTracing(link.TracingOptions{Program: f.coll.Programs["handle_node_flow"]})
	if err != nil {
		f.detachNAT()
		return nil, err
	}
	for _, listeners := range []uint32{1, 0} {
		if err = f.coll.Variables["walk_listeners"].Set(listeners); err == nil {
			_, err = readIter(f.coll.Programs["walk_sockets"], nil)
		}
		if err != nil {
			_ = l.Close()
			f.detachNAT()
			return nil, fmt.Errorf("the connections already open: %w", err)
		}
	}
	_ = f.coll.Variables["walked"].Set(uint32(1))
	f.attached, f.book.read = true, bootNs()
	return flowLink{l, f}, nil
}

func (f *nodeFlows) detachNAT() {
	if f.nat != nil {
		_ = f.nat.Close()
		f.nat = nil
	}
}

// flowLink reads the open connections once more before it lets go: past it, one can end
// unseen, and its socket be another's.
type flowLink struct {
	link.Link
	f *nodeFlows
}

func (l flowLink) Close() error {
	l.f.mu.Lock()
	defer l.f.mu.Unlock()
	if l.f.attached {
		_ = l.f.fileOpen(bootNs() / uint64(l.f.every))
		l.f.takeEnded(^uint64(0), l.f.kept, true, false)
		l.f.attached = false
	}
	l.f.detachNAT()
	return l.Link.Close()
}

func clearMap(m *ebpf.Map) error {
	key := make([]byte, m.KeySize())
	val := make([]byte, m.ValueSize())
	var keys [][]byte
	it := m.Iterate()
	for it.Next(&key, &val) {
		keys = append(keys, append([]byte(nil), key...))
	}
	for _, k := range keys {
		_ = m.Delete(k)
	}
	return it.Err()
}

func readIter(prog *ebpf.Program, over *ebpf.Map) ([]byte, error) {
	it, err := link.AttachIter(link.IterOptions{Program: prog, Map: over})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	rc, err := it.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// look reads the open connections into the book. Twice: the first time a connection is
// met it is only marked.
func (f *nodeFlows) look() error {
	for range 2 {
		data, err := readIter(f.coll.Programs["read_node_flows"], f.coll.Maps["flow_conns"])
		if err != nil {
			return fmt.Errorf("the open connections: %w", err)
		}
		open, err := decodeRecords[flowOpen](data, "node flows")
		if err != nil {
			return err
		}
		f.book.seen(open)
	}
	return nil
}

func (f *nodeFlows) fileOpen(slot uint64) error {
	err := f.look()
	f.book.gained(slot, bootNs(), f.kept, true)
	return err
}

// takeEnded adds the connections that ended, of the intervals before last. With file they
// are then gone.
func (f *nodeFlows) takeEnded(last uint64, rows flowRows, file, held bool) error {
	m := f.coll.Maps["flow_ended"]
	var id flowConnID
	var e flowEnded
	var gone []flowConnID
	it := m.Iterate()
	for it.Next(&id, &e) {
		if e.Slot >= last {
			continue
		}
		f.book.ended(id, e, rows, file, held)
		gone = append(gone, id)
	}
	if file {
		for i := range gone {
			_ = m.Delete(&gone[i])
		}
	}
	return it.Err()
}

// flows reads the intervals that ended before last, once; with wanted, what there is of
// the others too, which stays.
func (f *nodeFlows) flows(last uint64, wanted bool) (ended, open []NodeFlow, err error) {
	if f == nil {
		return nil, nil, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if last != f.last {
		if f.attached {
			f.attachNAT()
			err = errors.Join(err, f.fileOpen(last-1), f.dropNAT())
			f.forget()
		}
		err = errors.Join(err, f.takeEnded(last, f.kept, true, false), f.takeRows(last, f.kept, true))
		if err == nil {
			f.last = last
		}
	}
	for k, v := range f.kept {
		if k.Slot < last {
			ended = append(ended, k.flow(v, f.every))
			delete(f.kept, k)
		}
	}
	if !wanted {
		return ended, nil, err
	}
	rows := flowRows{}
	for k, v := range f.kept { // of a time before the hooks came off
		rows.add(k, v)
	}
	if f.attached {
		err = errors.Join(err, f.look())
		f.book.gained(bootNs()/uint64(f.every), bootNs(), rows, false)
	}
	err = errors.Join(err, f.takeEnded(^uint64(0), rows, false, true), f.takeRows(^uint64(0), rows, false))
	for k, v := range rows {
		open = append(open, k.flow(v, f.every))
	}
	return ended, open, err
}

func (f *nodeFlows) takeRows(last uint64, rows flowRows, file bool) (err error) {
	for _, name := range []string{"flow_rows", "flow_rest"} {
		m := f.coll.Maps[name]
		var k flowRowKey
		var v flowRow
		var gone []flowRowKey
		it := m.Iterate()
		for it.Next(&k, &v) {
			switch {
			case k.Slot >= last:
			case file:
				gone = append(gone, k)
			default:
				rows.add(k, v)
			}
		}
		err = errors.Join(err, it.Err())
		for i := range gone {
			if takeElem(m, &gone[i], &v) == nil {
				rows.add(gone[i], v)
			}
		}
	}
	return err
}

// forget drops from the book the connections whose end was lost.
func (f *nodeFlows) forget() {
	n := f.lost()
	if n == f.lostSeen {
		return
	}
	f.lostSeen = n
	var c [unsafe.Sizeof(flowOpen{})]byte
	conns, ended := f.coll.Maps["flow_conns"], f.coll.Maps["flow_ended"]
	for id := range f.book.conns {
		var e flowEnded
		v := c[:conns.ValueSize()]
		if conns.Lookup(&id.Sock, v) == nil && binary.NativeEndian.Uint64(v) == id.ID || ended.Lookup(&id, &e) == nil {
			continue
		}
		delete(f.book.conns, id)
	}
}

// dropNAT forgets the translations of connections that were never established.
func (f *nodeFlows) dropNAT() error {
	m := f.coll.Maps["flow_nat"]
	now := bootNs()
	var k flowNATKey
	var v flowNATTo
	var gone []flowNATKey
	it := m.Iterate()
	for it.Next(&k, &v) {
		if v.At+uint64(flowNATWait) < now {
			gone = append(gone, k)
		}
	}
	for i := range gone {
		_ = m.Delete(&gone[i])
	}
	return it.Err()
}

func (f *nodeFlows) lost() (n uint64) {
	if f != nil {
		_ = f.coll.Maps["flow_lost"].Lookup(uint32(0), &n)
	}
	return n
}

func (f *nodeFlows) skipped() (n uint64) {
	if f == nil {
		return 0
	}
	// The kprobe's: a translation missed is a peer that is not known, and no loss.
	if st, err := f.coll.Programs["handle_node_flow"].Stats(); err == nil {
		n = st.RecursionMisses
	}
	return n
}

func (f *nodeFlows) translations() string {
	if f == nil {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.natWhy
}

func (f *nodeFlows) close() {
	if f != nil {
		f.coll.Close()
	}
}

// Flows reads who talked to whom, by interval: those that ended before done, which are
// told once, and when they are wanted those that have not.
func (t *NodeTracer) Flows(done time.Duration, wanted bool) (ended, open []NodeFlow, err error) {
	return t.flows.flows(uint64(max(done, 0)/t.opts.AggInterval), wanted)
}

// FlowTranslations is why the address a connection really goes to may not be known. Empty:
// it is.
func (t *NodeTracer) FlowTranslations() string { return t.flows.translations() }
