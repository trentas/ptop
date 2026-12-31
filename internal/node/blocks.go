package node

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// How long the machine's disks take, and whose requests keep them (#238). It is part of
// ReadInterference: a workload's requests are in its row, and a disk has a row of its own.

// blockTracer is *bpf.NodeBlockTracer.
type blockTracer interface {
	Next() (bpf.NodeBlock, error)
	Open() ([]bpf.NodeBlockOpen, error)
	Lost() (bpf.NodeBlockLost, error)
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

func openBlockTracer() (blockTracer, error) {
	t, err := bpf.OpenNodeBlockTracer()
	if err != nil { // not a nil pointer in an interface
		return nil, err
	}
	return t, nil
}

// machinesOwn is whether a request is of no workload that the kernel names: it has no cgroup,
// or the root's.
func machinesOwn(cgroup uint64) bool { return cgroup <= 1 }

// diskUse is what one cgroup asked of a disk, or the disk's whole, by operation.
type diskUse [bpf.NodeBlockOps]bpf.NodeBlockSum

func (u *diskUse) add(o *diskUse) {
	for op := range u {
		u[op].Add(o[op])
	}
}

func (u *diskUse) deviceNs() (n uint64) {
	for _, s := range u {
		n += s.DeviceNs
	}
	return n
}

// disk is one device's requests, in an interval or over a window.
type disk struct {
	use  diskUse
	hist [bpf.NodeBlockOps][bpf.NodeRunqBuckets]uint64
}

func (d *disk) add(o *disk) {
	d.use.add(&o.use)
	for op := range d.hist {
		for i, n := range o.hist[op] {
			d.hist[op][i] += n
		}
	}
}

// turnBlocks is the interval's requests: by cgroup and disk, and by disk. The caller holds mu.
func (s *interference) turnBlocks(at *runqInterval) (map[uint64]map[string]*diskUse, error) {
	if s.blocks == nil {
		return nil, nil
	}
	at.blocks, at.disks = true, map[string]*disk{}
	got, err := s.blocks.Next()
	lost, lerr := s.blocks.Lost()
	if lerr == nil {
		at.noRoom = bpf.NodeBlockLost{Open: lost.Open - s.noRoom.Open, Owners: lost.Owners - s.noRoom.Owners, Disks: lost.Disks - s.noRoom.Disks}
		s.noRoom = lost
	}
	for k, d := range got.Disks {
		name := s.r.owners.devices.name(k.Device)
		to := at.disks[name]
		if to == nil {
			to = &disk{}
			at.disks[name] = to
		}
		one := &disk{}
		one.use[k.Op] = d.NodeBlockSum
		for i, n := range d.Hist {
			one.hist[k.Op][i] = uint64(n)
		}
		to.add(one)
	}
	by := map[uint64]map[string]*diskUse{}
	for k, sum := range got.Owners {
		id := k.CgroupID
		if machinesOwn(id) {
			id = 0
		}
		if by[id] == nil {
			by[id] = map[string]*diskUse{}
		}
		name := s.r.owners.devices.name(k.Device)
		if by[id][name] == nil {
			by[id][name] = &diskUse{}
		}
		by[id][name][k.Op].Add(sum)
	}
	at.unowned = by[0]
	delete(by, 0)
	return by, cmp.Or(err, lerr)
}

// ownersUntold is why the kernel charges no request to a cgroup. "": it does.
func ownersUntold(root string) string {
	if root == "" {
		return "no cgroup v2 hierarchy of the machine's is seen"
	}
	b, err := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return err.Error()
	}
	if !slices.Contains(strings.Fields(string(b)), "io") {
		return "the v2 hierarchy has no io controller"
	}
	return ""
}

func requestsWire(s bpf.NodeBlockSum) *pb.NodeDiskRequests {
	if s == (bpf.NodeBlockSum{}) {
		return nil
	}
	return &pb.NodeDiskRequests{Requests: s.Count, Bytes: s.Bytes, QueuedNs: s.QueuedNs, DeviceNs: s.DeviceNs}
}

func (u *diskUse) wire(device string, owner *pb.NodeOwner) *pb.NodeDiskUse {
	return &pb.NodeDiskUse{Device: device, Owner: owner, Reads: requestsWire(u[bpf.NodeBlockRead]),
		Writes: requestsWire(u[bpf.NodeBlockWrite]), Others: requestsWire(u[bpf.NodeBlockOther])}
}

// usesWire is a cgroup's disks, the one that took the longest first.
func usesWire(uses map[string]*diskUse) (out []*pb.NodeDiskUse) {
	for _, name := range byTime(uses, func(u *diskUse) uint64 { return u.deviceNs() }) {
		out = append(out, uses[name].wire(name, nil))
	}
	return out
}

func byTime[V any](m map[string]V, of func(V) uint64) []string {
	var names []string
	for n := range m {
		names = append(names, n)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(cmp.Compare(of(m[b]), of(m[a])), cmp.Compare(a, b)) })
	return names
}

// disksWire has every disk of the window, with the top cgroups by the time it was theirs.
func (r *Recorder) disksWire(disks map[string]*disk, unowned map[string]*diskUse, all []*waiter, open []bpf.NodeBlockOpen, top int) (out []*pb.NodeDiskTime) {
	held := map[string][]bpf.NodeBlockOpen{}
	for _, o := range open {
		name := r.owners.devices.name(o.Device)
		held[name] = append(held[name], o)
		if disks[name] == nil { // it has answered nothing yet
			disks[name] = &disk{}
		}
	}
	trim := func(h [bpf.NodeRunqBuckets]uint64) []uint64 {
		n := len(h)
		for n > 0 && h[n-1] == 0 {
			n--
		}
		return slices.Clone(h[:n])
	}
	for _, name := range byTime(disks, func(d *disk) uint64 { return d.use.deviceNs() }) {
		d := disks[name]
		w := &pb.NodeDiskTime{All: d.use.wire(name, nil), Open: uint32(len(held[name])),
			ReadHistogram: trim(d.hist[bpf.NodeBlockRead]), WriteHistogram: trim(d.hist[bpf.NodeBlockWrite])}
		for _, o := range held[name] {
			w.LongestOpenNs = max(w.LongestOpenNs, uint64(o.For))
		}
		if u := unowned[name]; u != nil {
			w.Unattributed = u.wire(name, nil)
		}
		var by []*waiter
		for _, one := range all {
			if one.disks[name] != nil {
				by = append(by, one)
			}
		}
		slices.SortFunc(by, func(a, b *waiter) int {
			return cmp.Or(cmp.Compare(b.disks[name].deviceNs(), a.disks[name].deviceNs()), cmp.Compare(a.owner.CgroupId, b.owner.CgroupId))
		})
		var rest *diskUse
		for i, one := range by {
			if i < top {
				w.Issuers = append(w.Issuers, one.disks[name].wire(name, one.owner))
				continue
			}
			if rest == nil {
				rest = &diskUse{}
			}
			rest.add(one.disks[name])
		}
		if rest != nil {
			w.OtherIssuers = rest.wire(name, nil)
		}
		out = append(out, w)
	}
	return out
}
