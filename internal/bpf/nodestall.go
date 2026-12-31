//go:build linux && ebpf

package bpf

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// NodeStallTracer counts what holds up the threads of each cgroup beside the queue for a CPU:
// the memory they free before they get any, and the softirqs on top of them (#238).
// nodestall.bpf.o.
type NodeStallTracer struct {
	coll *ebpf.Collection
	slot uint32
	// Why a part is not seen. "": it is.
	NoGlobal, NoMemcg, NoKswapd, NoSoftirq string

	links   []link.Link
	softirq []link.Link
}

// The exit is attached first: an entry whose exit is not seen would be charged to the next one.
var nodeSoftirqPrograms = []string{"handle_node_softirq_exit", "handle_node_softirq_entry"}

func OpenNodeStallTracer() (*NodeStallTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	t := &NodeStallTracer{}
	parts := []struct {
		programs []string
		why      *string
	}{
		{[]string{"handle_node_reclaim_end", "handle_node_reclaim_begin"}, &t.NoGlobal},
		{[]string{"handle_node_memcg_end", "handle_node_memcg_begin"}, &t.NoMemcg},
		{[]string{"handle_node_kswapd"}, &t.NoKswapd},
		{nodeSoftirqPrograms, &t.NoSoftirq},
	}
	var points []attachPoint
	for _, p := range parts {
		for _, name := range p.programs {
			ap, _ := attachPointFor(name)
			points = append(points, ap)
		}
	}
	view, err := loadKernelView(points)
	if err != nil {
		return nil, err
	}
	spec, _, err := loadCollectionSpec(nodeStallBPFObj, "node stalls")
	if err != nil {
		return nil, err
	}
	for _, ap := range points {
		v := view.check(ap)
		if v.Refused == "" {
			continue
		}
		for _, p := range parts {
			if slices.Contains(p.programs, ap.Program) {
				*p.why = cmp.Or(*p.why, fmt.Sprintf("%s: %s", v.Point(), v.Refused))
				for _, name := range p.programs {
					delete(spec.Programs, name)
				}
			}
		}
	}
	if len(spec.Programs) == 0 {
		return nil, errors.New(cmp.Or(t.NoGlobal, t.NoSoftirq))
	}
	t.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, p := range parts {
		if *p.why != "" || p.why == &t.NoSoftirq {
			continue
		}
		links, err := t.attach(p.programs)
		if err != nil {
			t.Close()
			return nil, err
		}
		t.links = append(t.links, links...)
	}
	if err := t.Softirq(true); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *NodeStallTracer) attach(programs []string) (links []link.Link, err error) {
	for _, name := range programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.coll.Programs[name]})
		if err != nil {
			closeAll(links)
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		links = append(links, l)
	}
	return links, nil
}

func closeAll(links []link.Link) {
	for _, l := range links {
		_ = l.Close()
	}
}

// Softirq turns the softirqs' time on, or off.
func (t *NodeStallTracer) Softirq(on bool) (err error) {
	if t.NoSoftirq != "" || on == (t.softirq != nil) {
		return nil
	}
	if on {
		t.softirq, err = t.attach(nodeSoftirqPrograms)
		return err
	}
	// The entry goes first, and the exits of the softirqs that run clear what it left: read
	// once this is on again, it would be all the time between.
	closeAll(t.softirq[1:])
	time.Sleep(nodeRunqSettle)
	closeAll(t.softirq[:1])
	t.softirq = nil
	return nil
}

// Next ends the interval, and has what held up each cgroup in it. A stall is in the interval
// that it ended in.
func (t *NodeStallTracer) Next() (map[uint64]*NodeStall, error) {
	ended := t.slot
	t.slot++
	if err := t.coll.Maps["stall_cfg"].Put(uint32(0), t.slot); err != nil {
		return nil, fmt.Errorf("stall_cfg: %w", err)
	}
	time.Sleep(nodeRunqSettle)
	out := map[uint64]*NodeStall{}
	of := func(cgroup uint64) *NodeStall {
		if out[cgroup] == nil {
			out[cgroup] = &NodeStall{}
		}
		return out[cgroup]
	}
	var errs []error
	reclaims := t.coll.Maps["stall_reclaim"]
	rk := make([]nodeReclaimKey, reclaims.MaxEntries())
	n, err := allKeys(reclaims, rk)
	errs = append(errs, err)
	for _, k := range rk[:n] {
		if k.Slot > ended {
			continue
		}
		var r NodeReclaim
		err := reclaims.Lookup(&k, &r)
		if err == nil {
			err = reclaims.Delete(&k)
		}
		errs = append(errs, err)
		to := &of(k.Cgroup).Global
		if k.Kind != 0 {
			to = &of(k.Cgroup).Memcg
		}
		to.Count, to.Ns = to.Count+r.Count, to.Ns+r.Ns
	}
	softirqs := t.coll.Maps["stall_softirq"]
	sk := make([]nodeSoftirqKey, softirqs.MaxEntries())
	n, err = allKeys(softirqs, sk)
	errs = append(errs, err)
	for _, k := range sk[:n] {
		if k.Slot > uint64(ended) {
			continue
		}
		cpus, err := takeRow[nodeSoftirqKey, [NodeSoftirqs]uint64](softirqs, k)
		errs = append(errs, err)
		for _, c := range cpus {
			for i, ns := range c {
				of(k.Cgroup).Softirq[i] += ns
			}
		}
	}
	return out, errors.Join(errs...)
}

// takeRow reads a per-CPU row that nobody writes any more, and deletes it.
func takeRow[K, V any](m *ebpf.Map, k K) (cpus []V, err error) {
	if err = m.LookupAndDelete(&k, &cpus); errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EINVAL) {
		// Before 5.14 there is no such call for this kind of map.
		if err = m.Lookup(&k, &cpus); err == nil {
			err = m.Delete(&k)
		}
	}
	return cpus, err
}

// Open is the reclaims that threads are in now.
func (t *NodeStallTracer) Open() (out []NodeStallOpen, err error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return nil, err
	}
	now := uint64(ts.Nano())
	var tid uint32
	var o nodeStallOpen
	for it := t.coll.Maps["stall_open"].Iterate(); it.Next(&tid, &o); {
		out = append(out, NodeStallOpen{o.Cgroup, o.Kind != 0, time.Duration(now - min(now, o.At))})
	}
	return out, nil
}

// Totals is what is counted by CPU, since the open.
func (t *NodeStallTracer) Totals() (sum NodeStallCPU, err error) {
	var cpus []NodeStallCPU
	if err := t.coll.Maps["stall_cpu"].Lookup(uint32(0), &cpus); err != nil {
		return sum, err
	}
	for _, c := range cpus {
		sum.Add(c)
	}
	return sum, nil
}

func (t *NodeStallTracer) RunTime() (time.Duration, uint64) { return runTime(t.coll) }

// MapBytes is the kernel memory the maps are charged.
func (t *NodeStallTracer) MapBytes() uint64 { return memlock(t.coll) }

func (t *NodeStallTracer) Close() error {
	closeAll(t.softirq)
	closeAll(t.links)
	t.softirq, t.links = nil, nil
	t.coll.Close()
	return nil
}
