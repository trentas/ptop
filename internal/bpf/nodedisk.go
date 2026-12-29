//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// nodeDisk is node mode's count of what is written to the disks (#240): a
// collection of its own, which a kernel can refuse alone.
type nodeDisk struct {
	coll *ebpf.Collection
	prog string

	// writes' alone, which has one caller at a time.
	keys []nodeDiskKey
	vals []nodeDiskVal
	last uint64 // the first interval that had not ended at the last reading
}

// nodeDiskPrograms are one program for two events: a kernel has one of them.
var nodeDiskPrograms = []string{"handle_node_dirty_folio", "handle_node_dirty_page"}

const nodeDiskWithout = "nothing written to a disk is seen"

var nodeDiskKeys, nodeDiskFull atomic.Uint32

// NodeDiskKeysForSelftest makes the next tracers' tables hold n files, and as many
// places. The returned func undoes it.
func NodeDiskKeysForSelftest(n uint32) func() {
	nodeDiskKeys.Store(n)
	return func() { nodeDiskKeys.Store(0) }
}

// NodeDiskFullForSelftest makes the next tracers count n pages of a CPU's 16.8ms one
// by one, and sample the rest.
func NodeDiskFullForSelftest(n uint32) func() {
	nodeDiskFull.Store(n)
	return func() { nodeDiskFull.Store(0) }
}

func openNodeDisk(view kernelView, every time.Duration) (*nodeDisk, error) {
	spec, _, err := loadCollectionSpec(nodeDiskBPFObj, "node disk")
	if err != nil {
		return nil, err
	}
	d := &nodeDisk{}
	var why error
	for _, name := range nodeDiskPrograms {
		ap, _ := attachPointFor(name)
		v := view.check(ap)
		if d.prog != "" || v.Refused != "" {
			delete(spec.Programs, name)
			if d.prog == "" && (why == nil || v.Refused != noSuchEvent) {
				why = fmt.Errorf("%s: %s", v.Point(), v.Refused)
			}
			continue
		}
		d.prog = name
	}
	if d.prog == "" {
		return nil, why
	}
	if err := spec.Variables["agg_interval_ns"].Set(uint64(every)); err != nil {
		return nil, err
	}
	if n := nodeDiskFull.Load(); n != 0 {
		if err := spec.Variables["disk_full"].Set(n); err != nil {
			return nil, err
		}
	}
	if n := nodeDiskKeys.Load(); n != 0 {
		spec.Maps["node_disk"].MaxEntries, spec.Maps["node_disk_rest"].MaxEntries = n, n
	}
	if d.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return d, nil
}

func (d *nodeDisk) attach() (link.Link, error) {
	return link.AttachTracing(link.TracingOptions{Program: d.coll.Programs[d.prog]})
}

// writes reads the counts of the intervals that ended before last, and removes them;
// with wanted, those of the others too, which stay.
func (d *nodeDisk) writes(last uint64, every time.Duration, wanted bool) (ended, open []NodeDiskWrite, err error) {
	if d == nil || last == d.last && !wanted {
		return nil, nil, nil
	}
	page := uint64(os.Getpagesize())
	names := map[nodeDiskKey]*nodeDiskName{}
	name := func(k nodeDiskKey) (string, bool) {
		n, ok := names[k]
		if !ok {
			n = new(nodeDiskName)
			_ = d.coll.Maps["disk_names"].Lookup(&k, n) // or it is empty
			names[k] = n
		}
		return n.path()
	}
	for _, table := range []string{"node_disk", "node_disk_rest"} {
		m := d.coll.Maps[table]
		if n := int(m.MaxEntries()); len(d.keys) < n {
			d.keys, d.vals = make([]nodeDiskKey, n), make([]nodeDiskVal, n)
		}
		var at ebpf.MapBatchCursor
		n, e := m.BatchLookup(&at, d.keys, d.vals, nil)
		if e != nil && !errors.Is(e, ebpf.ErrKeyNotExist) { // which is: that was all
			err = errors.Join(err, e)
		}
		for i, k := range d.keys[:n] {
			v := d.vals[i]
			if uint64(k.Slot) >= last {
				if wanted {
					open = append(open, k.write(v, every, page, name))
				}
				continue
			}
			_ = m.LookupAndDelete(&k, &v) // read again as it goes
			ended = append(ended, k.write(v, every, page, name))
		}
	}
	if err == nil {
		d.last = last
	}
	return ended, open, err
}

func (d *nodeDisk) lost() (n uint64) {
	if d != nil {
		_ = d.coll.Maps["disk_lost"].Lookup(uint32(0), &n)
	}
	return n
}

func (d *nodeDisk) skipped() uint64 {
	if d == nil {
		return 0
	}
	st, err := d.coll.Programs[d.prog].Stats()
	if err != nil {
		return 0
	}
	return st.RecursionMisses
}

func (d *nodeDisk) close() {
	if d != nil {
		d.coll.Close()
	}
}

// DiskWrites reads what was written to the disks, by interval: those that ended before
// done, which are removed, and when they are wanted those that have not.
func (t *NodeTracer) DiskWrites(done time.Duration, wanted bool) (ended, open []NodeDiskWrite, err error) {
	return t.disk.writes(uint64(max(done, 0)/t.opts.AggInterval), t.opts.AggInterval, wanted)
}
