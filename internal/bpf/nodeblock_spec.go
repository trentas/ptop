package bpf

import "time"

// How long the machine's disks take, and whose requests they are (#238), as
// programs/nodeblock.bpf.c counts it. Build-tag-free: internal/node reads it in both builds.

// NodeBlockOp is what a request does.
type NodeBlockOp uint32

const (
	NodeBlockRead NodeBlockOp = iota
	NodeBlockWrite
	NodeBlockOther // a flush, a discard, and the rest
	NodeBlockOps
)

// NodeBlockSum mirrors struct sum: requests that a device was done with.
type NodeBlockSum struct {
	Count    uint64
	Bytes    uint64
	QueuedNs uint64 // from when each was made until the device had it
	DeviceNs uint64 // and from then until it was done
}

func (s *NodeBlockSum) Add(o NodeBlockSum) {
	s.Count, s.Bytes, s.QueuedNs, s.DeviceNs = s.Count+o.Count, s.Bytes+o.Bytes, s.QueuedNs+o.QueuedNs, s.DeviceNs+o.DeviceNs
}

// NodeBlockDisk mirrors struct disk. Hist is of DeviceNs, with NodeRunqBucket's buckets.
type NodeBlockDisk struct {
	NodeBlockSum
	Hist [NodeRunqBuckets]uint32
}

func (d *NodeBlockDisk) Add(o NodeBlockDisk) {
	d.NodeBlockSum.Add(o.NodeBlockSum)
	for i, n := range o.Hist {
		d.Hist[i] += n
	}
}

// NodeBlockOwner is whose requests they are. CgroupID is the root's for the machine's own, and
// for those the kernel does not say it of.
type NodeBlockOwner struct {
	CgroupID uint64
	Device   NodeDevice
	Op       NodeBlockOp
}

// NodeBlockDevice is a device's requests of one kind.
type NodeBlockDevice struct {
	Device NodeDevice
	Op     NodeBlockOp
}

// NodeBlock is an interval.
type NodeBlock struct {
	Owners map[NodeBlockOwner]NodeBlockSum
	Disks  map[NodeBlockDevice]NodeBlockDisk
}

// NodeBlockLost mirrors struct lost, since the programs were loaded: requests with no room.
type NodeBlockLost struct {
	Open   uint64 // as they were issued: in no count
	Owners uint64 // in the device's count, and in no owner's
	Disks  uint64 // in no device's
}

// NodeBlockOpen is a request that a device still has.
type NodeBlockOpen struct {
	NodeBlockOwner
	For time.Duration
}

// These mirror struct open, owner_key and disk_key.
type nodeBlockOpen struct {
	At, Queued, Cgroup uint64
	Dev, Op            uint32
}
type nodeBlockOwnerKey struct {
	Cgroup  uint64
	Dev, Op uint32
	Slot    uint64
}
type nodeBlockDiskKey struct {
	Dev, Op uint32
	Slot    uint64
}
