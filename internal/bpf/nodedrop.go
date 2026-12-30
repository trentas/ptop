//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// nodeDrops is node mode's count of the packets dropped (#232): a collection of its
// own, which a kernel that gives no reason refuses alone.
type nodeDrops struct {
	coll    *ebpf.Collection
	reasons *dropReasons

	// aggregates' alone, which has one caller at a time.
	keys []nodeDropKey
	vals []nodeDropVal
}

var nodeDropRows, nodeDropFull atomic.Uint32

// NodeDropRowsForSelftest makes the next tracers' tables hold n rows each. The returned
// func undoes it.
func NodeDropRowsForSelftest(n uint32) func() {
	nodeDropRows.Store(n)
	return func() { nodeDropRows.Store(0) }
}

// NodeDropFullForSelftest makes the next tracers count n packets of a CPU's 16.8ms one
// by one, and sample the rest.
func NodeDropFullForSelftest(n uint32) func() {
	nodeDropFull.Store(n)
	return func() { nodeDropFull.Store(0) }
}

func openNodeDrops(view kernelView, every time.Duration) (*nodeDrops, error) {
	ap, _ := attachPointFor("handle_node_drop")
	v := view.check(ap)
	if v.Refused != "" {
		return nil, errors.New(v.Refused)
	}
	spec, _, err := loadCollectionSpec(nodeDropBPFObj, "node drops")
	if err != nil {
		return nil, err
	}
	d := &nodeDrops{reasons: readDropReasons(view.btf, view.module)}
	if err := spec.Variables["agg_interval_ns"].Set(uint64(every)); err != nil {
		return nil, fmt.Errorf("set agg_interval_ns: %w", err)
	}
	if err := setDropVariables(spec, d.reasons, v.Has["rx_sk"]); err != nil {
		return nil, err
	}
	if n := nodeDropRows.Load(); n != 0 {
		spec.Maps["node_drops"].MaxEntries, spec.Maps["node_drops_rest"].MaxEntries = n, n
	}
	if d.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return d, nil
}

// setDropVariables sets what drop.bpf.h has of the running kernel, and the selftest's pace.
func setDropVariables(spec *ebpf.CollectionSpec, reasons *dropReasons, rxSock bool) error {
	set := map[string]uint32{"reason_none": reasons.number("not_specified"), "reason_purge": reasons.number("queue_purge")}
	if rxSock {
		set["has_rx_sk"] = 1
	}
	if n := nodeDropFull.Load(); n != 0 {
		set["drop_full"] = n
	}
	for name, value := range set {
		if err := spec.Variables[name].Set(value); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	return nil
}

func (d *nodeDrops) attach() (link.Link, error) {
	return link.AttachTracing(link.TracingOptions{Program: d.coll.Programs["handle_node_drop"]})
}

// aggregates reads the counts, and removes those of the intervals that ended before
// last.
func (d *nodeDrops) aggregates(last uint64, every time.Duration) (ended, open []NodeAggregate, err error) {
	if d == nil {
		return nil, nil, nil
	}
	function := dropFunctions(d.coll)
	for _, table := range []string{"node_drops", "node_drops_rest"} {
		m := d.coll.Maps[table]
		if n := int(m.MaxEntries()); len(d.keys) < n {
			d.keys, d.vals = make([]nodeDropKey, n), make([]nodeDropVal, n)
		}
		var at ebpf.MapBatchCursor
		n, e := m.BatchLookup(&at, d.keys, d.vals, nil)
		if e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) { // which is: that was all
			err = errors.Join(err, e)
		}
		for i, k := range d.keys[:n] {
			v := d.vals[i]
			if uint64(k.Slot) >= last {
				open = append(open, k.aggregate(v, every, d.reasons.name, function))
				continue
			}
			_ = m.LookupAndDelete(&k, &v) // read again as it goes
			ended = append(ended, k.aggregate(v, every, d.reasons.name, function))
		}
	}
	return ended, open, err
}

// dropFunctions names addresses for one reading. The names are not kept past it: a module
// can go, and another have its place.
func dropFunctions(coll *ebpf.Collection) func(at uint64) string {
	names := map[uint64]string{}
	return func(at uint64) string {
		name, ok := names[at]
		if !ok {
			name = dropFunctionAt(coll, at)
			names[at] = name
		}
		return name
	}
}

// dropFunctionAt asks the kernel which of its functions an address is in. Empty: it cannot
// say.
func dropFunctionAt(coll *ebpf.Collection, at uint64) string {
	var place struct {
		At   uint64
		Name [96]byte
	}
	place.At = at
	m := coll.Maps["drop_place"]
	if m.Put(uint32(0), &place) != nil {
		return ""
	}
	if failed, err := coll.Programs["name_drop_place"].Run(&ebpf.RunOptions{}); err != nil || failed != 0 {
		return ""
	}
	if m.Lookup(uint32(0), &place) != nil {
		return ""
	}
	return dropFunction(unix.ByteSliceToString(place.Name[:]))
}

func (d *nodeDrops) lost() map[NodeKind]uint64 {
	out := map[NodeKind]uint64{}
	if d == nil {
		return out
	}
	for k := range uint32(2) {
		var n uint64
		if d.coll.Maps["drop_lost"].Lookup(k, &n) == nil && n > 0 {
			out[NodePacketDrop+NodeKind(k)] = n
		}
	}
	return out
}

// HasDropReason reports whether the kernel drops packets for a reason of this name.
func (t *NodeTracer) HasDropReason(name string) bool {
	return t.drops != nil && t.drops.reasons.has(name)
}

// DropsLeftOut is how many packets were not looked at, because a CPU dropped too many:
// one in sixteen stood for them.
func (t *NodeTracer) DropsLeftOut() map[NodeKind]uint64 {
	out := map[NodeKind]uint64{}
	if t.drops == nil {
		return out
	}
	for k, n := range dropsLeftOut(t.drops.coll) {
		if n > 0 {
			out[NodePacketDrop+NodeKind(k)] = n
		}
	}
	return out
}

// dropsLeftOut is how many packets of each kind were not looked at.
func dropsLeftOut(coll *ebpf.Collection) (out [2]uint64) {
	cpus := make([]struct {
		Tick uint64
		Seen [2]uint32
		Left [2]uint64
	}, ebpf.MustPossibleCPU())
	if coll.Maps["drop_pace"].Lookup(uint32(0), &cpus) != nil {
		return out
	}
	for _, c := range cpus {
		for k, n := range c.Left {
			out[k] += n
		}
	}
	return out
}

func (d *nodeDrops) skipped() uint64 {
	if d == nil {
		return 0
	}
	st, err := d.coll.Programs["handle_node_drop"].Stats()
	if err != nil {
		return 0
	}
	return st.RecursionMisses
}

func (d *nodeDrops) close() {
	if d != nil {
		d.coll.Close()
	}
}
