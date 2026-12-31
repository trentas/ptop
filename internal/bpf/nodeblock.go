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

// NodeBlockTracer times the requests of the machine's disks (#238): nodeblock.bpf.o.
type NodeBlockTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	slot  uint64
}

func OpenNodeBlockTracer() (*NodeBlockTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	// The completion's first: a request whose end is not seen would stay for ever.
	complete, _ := attachPointFor("handle_node_block_complete")
	issue, _ := attachPointFor("handle_node_block_issue")
	older, _ := attachPointFor(issue.Or)
	view, err := loadKernelView([]attachPoint{complete, issue, older})
	if err != nil {
		return nil, err
	}
	spec, _, err := loadCollectionSpec(nodeBlockBPFObj, "node block")
	if err != nil {
		return nil, err
	}
	use, not := issue, older
	if view.check(issue).Refused != "" {
		use, not = older, issue
	}
	delete(spec.Programs, not.Program)
	for _, ap := range []attachPoint{complete, use} {
		if v := view.check(ap); v.Refused != "" {
			return nil, fmt.Errorf("%s: %s", v.Point(), v.Refused)
		}
	}
	t := &NodeBlockTracer{}
	if t.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	for _, ap := range []attachPoint{complete, use} {
		l, err := link.AttachTracing(link.TracingOptions{Program: t.coll.Programs[ap.Program]})
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach %s: %w", ap.Program, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// Next ends the interval, and has the requests that were done in it.
func (t *NodeBlockTracer) Next() (NodeBlock, error) {
	out := NodeBlock{map[NodeBlockOwner]NodeBlockSum{}, map[NodeBlockDevice]NodeBlockDisk{}}
	ended := t.slot
	t.slot++
	if err := t.coll.Maps["blk_cfg"].Put(uint32(0), t.slot); err != nil {
		return out, fmt.Errorf("blk_cfg: %w", err)
	}
	time.Sleep(nodeRunqSettle)
	var errs []error
	owners := t.coll.Maps["blk_owners"]
	ok := make([]nodeBlockOwnerKey, owners.MaxEntries())
	n, err := allKeys(owners, ok)
	errs = append(errs, err)
	for _, k := range ok[:n] {
		if k.Slot > ended {
			continue
		}
		cpus, err := takeRow[nodeBlockOwnerKey, NodeBlockSum](owners, k)
		errs = append(errs, err)
		id := NodeBlockOwner{k.Cgroup, NodeDevice(k.Dev), NodeBlockOp(k.Op)}
		sum := out.Owners[id]
		for _, c := range cpus {
			sum.Add(c)
		}
		out.Owners[id] = sum
	}
	disks := t.coll.Maps["blk_disks"]
	dk := make([]nodeBlockDiskKey, disks.MaxEntries())
	n, err = allKeys(disks, dk)
	errs = append(errs, err)
	for _, k := range dk[:n] {
		if k.Slot > ended {
			continue
		}
		cpus, err := takeRow[nodeBlockDiskKey, NodeBlockDisk](disks, k)
		errs = append(errs, err)
		id := NodeBlockDevice{NodeDevice(k.Dev), NodeBlockOp(k.Op)}
		sum := out.Disks[id]
		for _, c := range cpus {
			sum.Add(c)
		}
		out.Disks[id] = sum
	}
	return out, errors.Join(errs...)
}

// Open is the requests the devices have now.
func (t *NodeBlockTracer) Open() (out []NodeBlockOpen, err error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return nil, err
	}
	now := uint64(ts.Nano())
	var rq uint64
	var o nodeBlockOpen
	for it := t.coll.Maps["blk_open"].Iterate(); it.Next(&rq, &o); {
		out = append(out, NodeBlockOpen{NodeBlockOwner{o.Cgroup, NodeDevice(o.Dev), NodeBlockOp(o.Op)}, time.Duration(now - min(now, o.At))})
	}
	return out, nil
}

// Lost is what found no room, since the open.
func (t *NodeBlockTracer) Lost() (sum NodeBlockLost, err error) {
	var cpus []NodeBlockLost
	if err := t.coll.Maps["blk_lost"].Lookup(uint32(0), &cpus); err != nil {
		return sum, err
	}
	for _, l := range cpus {
		sum.Open, sum.Owners, sum.Disks = sum.Open+l.Open, sum.Owners+l.Owners, sum.Disks+l.Disks
	}
	return sum, nil
}

func (t *NodeBlockTracer) RunTime() (time.Duration, uint64) { return runTime(t.coll) }

// MapBytes is the kernel memory the maps are charged.
func (t *NodeBlockTracer) MapBytes() uint64 { return memlock(t.coll) }

func (t *NodeBlockTracer) Close() error {
	closeAll(t.links)
	t.links = nil
	t.coll.Close()
	return nil
}
