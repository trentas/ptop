//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// nodeDrops is node mode's count of the packets dropped (#232): a collection of its
// own, which a kernel that gives no reason refuses alone.
type nodeDrops struct {
	coll    *ebpf.Collection
	reasons *dropReasons
	text    *kernelText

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
	d := &nodeDrops{
		reasons: readDropReasons(view.btf, view.module),
		text:    &kernelText{open: func() (io.ReadCloser, error) { return os.Open(kallsymsPath) }, names: map[uint64]string{}},
	}
	set := map[string]any{
		"agg_interval_ns": uint64(every),
		"reason_none":     d.reasons.number("not_specified"),
		"reason_purge":    d.reasons.number("queue_purge"),
	}
	if v.Has["rx_sk"] {
		set["has_rx_sk"] = uint32(1)
	}
	if n := nodeDropFull.Load(); n != 0 {
		set["drop_full"] = n
	}
	for name, value := range set {
		if err := spec.Variables[name].Set(value); err != nil {
			return nil, fmt.Errorf("set %s: %w", name, err)
		}
	}
	if n := nodeDropRows.Load(); n != 0 {
		spec.Maps["node_drops"].MaxEntries, spec.Maps["node_drops_rest"].MaxEntries = n, n
	}
	if d.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return d, nil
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
		places := make([]uint64, 0, n)
		for _, k := range d.keys[:n] {
			places = append(places, k.Location)
		}
		d.text.learn(places)
		for i, k := range d.keys[:n] {
			v := d.vals[i]
			if uint64(k.Slot) >= last {
				open = append(open, k.aggregate(v, every, d.reasons.name, d.text.name))
				continue
			}
			_ = m.LookupAndDelete(&k, &v) // read again as it goes
			ended = append(ended, k.aggregate(v, every, d.reasons.name, d.text.name))
		}
	}
	return ended, open, err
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
	cpus := make([]struct {
		Tick uint64
		Seen [2]uint32
		Left [2]uint64
	}, ebpf.MustPossibleCPU())
	if t.drops.coll.Maps["drop_pace"].Lookup(uint32(0), &cpus) != nil {
		return out
	}
	for _, c := range cpus {
		for k, n := range c.Left {
			if n > 0 {
				out[NodePacketDrop+NodeKind(k)] += n
			}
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
