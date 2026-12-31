//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// nodeRunqSettle is how long after an interval its rows are read: a program that had begun
// in it is done by then.
const nodeRunqSettle = 10 * time.Millisecond

// NodeRunqTracer counts how long each cgroup of the machine waits for a CPU, and which had it
// (#238): noderunq.bpf.o.
type NodeRunqTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	cfg   nodeRunqCfg
	// NoQuota is why a cgroup's own CPU quota is not told apart. "": it is.
	NoQuota string
}

const nodeRunqQuotaProgram = "handle_node_unthrottle"

// The move's first: from its attach on, no task that sleeps passes for one that waits.
var nodeRunqPrograms = []string{"handle_node_runq_move", nodeRunqQuotaProgram, "handle_node_runq"}

func OpenNodeRunqTracer() (*NodeRunqTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	var points []attachPoint
	for _, name := range nodeRunqPrograms {
		ap, _ := attachPointFor(name)
		points = append(points, ap)
	}
	view, err := loadKernelView(points)
	if err != nil {
		return nil, err
	}
	spec, _, err := loadCollectionSpec(nodeRunqBPFObj, "node run queue")
	if err != nil {
		return nil, err
	}
	t := &NodeRunqTracer{cfg: nodeRunqCfg{Who: 1, Threshold: uint64(NodeRunqThreshold)}}
	for _, ap := range points {
		v := view.check(ap)
		if v.Refused == "" {
			continue
		}
		if ap.Program != nodeRunqQuotaProgram {
			return nil, fmt.Errorf("%s: %s", v.Point(), v.Refused)
		}
		t.NoQuota = fmt.Sprintf("%s: %s", v.Point(), v.Refused)
		delete(spec.Programs, ap.Program)
	}
	opts := ebpf.CollectionOptions{Cache: view.cache}
	t.coll, err = ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil && t.NoQuota == "" { // a kernel without CPU quotas has no such field
		t.NoQuota = err.Error()
		delete(spec.Programs, nodeRunqQuotaProgram)
		t.coll, err = ebpf.NewCollectionWithOptions(spec, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	fail := func(err error) (*NodeRunqTracer, error) {
		t.Close()
		return nil, err
	}
	if err := t.write(); err != nil {
		return fail(err)
	}
	for _, ap := range points {
		prog := t.coll.Programs[ap.Program]
		if prog == nil {
			continue
		}
		var l link.Link
		if ap.Kind == AttachKindKprobe {
			l, err = link.Kprobe(ap.Name, prog, nil)
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: prog})
		}
		switch {
		case err == nil:
			t.links = append(t.links, l)
		case ap.Program == nodeRunqQuotaProgram:
			t.NoQuota = err.Error()
		default:
			return fail(fmt.Errorf("attach %s: %w", ap.Program, err))
		}
	}
	return t, nil
}

func (t *NodeRunqTracer) write() error {
	if err := t.coll.Maps["runq_cfg"].Put(uint32(0), t.cfg); err != nil {
		return fmt.Errorf("runq_cfg: %w", err)
	}
	return nil
}

// Attribute turns on, or off, who ran in the long waits. The waits are counted either way.
func (t *NodeRunqTracer) Attribute(on bool) error {
	t.cfg.Who = 0
	if on {
		t.cfg.Who = 1
	}
	return t.write()
}

// Next ends the interval, and has what each cgroup waited in it.
func (t *NodeRunqTracer) Next() (map[uint64]*NodeRunq, error) {
	ended := uint64(t.cfg.Slot)
	t.cfg.Slot++
	if err := t.write(); err != nil {
		return nil, err
	}
	time.Sleep(nodeRunqSettle)
	out := map[uint64]*NodeRunq{}
	of := func(cgroup uint64) *NodeRunq {
		if out[cgroup] == nil {
			out[cgroup] = &NodeRunq{By: map[uint64]uint64{}}
		}
		return out[cgroup]
	}
	var errs []error
	waits := t.coll.Maps["runq_waits"]
	keys := make([]nodeRunqKey, waits.MaxEntries())
	n, err := allKeys(waits, keys)
	errs = append(errs, err)
	for _, k := range keys[:n] {
		if k.Slot > ended {
			continue
		}
		var cpus []NodeRunqWait
		if err := waits.LookupAndDelete(&k, &cpus); errors.Is(err, ebpf.ErrNotSupported) || errors.Is(err, unix.EINVAL) {
			// Before 5.14 there is no such call for this kind of map. Nobody writes the row now.
			if err = waits.Lookup(&k, &cpus); err == nil {
				err = waits.Delete(&k)
			}
			errs = append(errs, err)
		} else {
			errs = append(errs, err)
		}
		for _, w := range cpus {
			of(k.Cgroup).add(w)
		}
	}
	pairs := t.coll.Maps["runq_pairs"]
	pk := make([]nodeRunqPair, pairs.MaxEntries())
	n, err = allKeys(pairs, pk)
	errs = append(errs, err)
	for _, k := range pk[:n] {
		if k.Slot > ended {
			continue
		}
		var ns uint64
		err := pairs.Lookup(&k, &ns)
		if err == nil {
			err = pairs.Delete(&k)
		}
		errs = append(errs, err)
		of(k.Waiter).By[k.Occupant] += ns
	}
	return out, errors.Join(errs...)
}

// allKeys fills keys with the map's, and says how many it has.
func allKeys[K any](m *ebpf.Map, keys []K) (n int, err error) {
	var prev any
	for n < len(keys) {
		if err := m.NextKey(prev, &keys[n]); errors.Is(err, ebpf.ErrKeyNotExist) {
			return n, nil
		} else if err != nil {
			return n, err
		}
		prev = &keys[n]
		n++
	}
	return n, nil
}

// Lost is what found no room or was not measured, since the open.
func (t *NodeRunqTracer) Lost() (sum NodeRunqLost, err error) {
	var cpus []NodeRunqLost
	if err := t.coll.Maps["runq_lost"].Lookup(uint32(0), &cpus); err != nil {
		return sum, err
	}
	for _, l := range cpus {
		sum.Waits += l.Waits
		sum.PairNs += l.PairNs
		sum.FalseMarks += l.FalseMarks
		sum.Unmarked += l.Unmarked
	}
	return sum, nil
}

func (t *NodeRunqTracer) RunTime() (time.Duration, uint64) { return runTime(t.coll) }

// MapBytes is the kernel memory the maps are charged.
func (t *NodeRunqTracer) MapBytes() uint64 { return memlock(t.coll) }

func (t *NodeRunqTracer) Close() error {
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	t.coll.Close()
	return nil
}
