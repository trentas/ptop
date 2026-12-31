package bpf

import "time"

// What holds up each cgroup's threads beside the queue for a CPU (#238), as
// programs/nodestall.bpf.c counts it. Build-tag-free: internal/node reads it in both builds.

// NodeSoftirqs is how many softirq vectors there are, and NodeSoftirqNames what
// /proc/softirqs calls them.
const NodeSoftirqs = 10

var NodeSoftirqNames = [NodeSoftirqs]string{"HI", "TIMER", "NET_TX", "NET_RX", "BLOCK", "IRQ_POLL", "TASKLET", "SCHED", "HRTIMER", "RCU"}

// NodeReclaim mirrors struct reclaim: the times a cgroup's threads freed memory before they
// got any.
type NodeReclaim struct{ Count, Ns uint64 }

// NodeStall is one cgroup's.
type NodeStall struct {
	Global  NodeReclaim // the machine was short of memory
	Memcg   NodeReclaim // a cgroup was at its own limit
	Softirq [NodeSoftirqs]uint64
}

// Add adds up two intervals.
func (s *NodeStall) Add(o *NodeStall) {
	s.Global.Count, s.Global.Ns = s.Global.Count+o.Global.Count, s.Global.Ns+o.Global.Ns
	s.Memcg.Count, s.Memcg.Ns = s.Memcg.Count+o.Memcg.Count, s.Memcg.Ns+o.Memcg.Ns
	for i, ns := range o.Softirq {
		s.Softirq[i] += ns
	}
}

// NodeStallCPU mirrors struct stall_cpu. All but At add up, since the programs were loaded.
type NodeStallCPU struct {
	At            uint64
	IdleNs        [NodeSoftirqs]uint64 // softirqs on a CPU that had nothing to run
	ThreadNs      [NodeSoftirqs]uint64 // and in the kernel's own thread for them
	KswapdWakes   uint64
	LostSoftirqNs uint64
	LostReclaim   uint64
}

// Add adds up two CPUs, or two intervals.
func (c *NodeStallCPU) Add(o NodeStallCPU) {
	for i := range c.IdleNs {
		c.IdleNs[i] += o.IdleNs[i]
		c.ThreadNs[i] += o.ThreadNs[i]
	}
	c.KswapdWakes, c.LostSoftirqNs, c.LostReclaim = c.KswapdWakes+o.KswapdWakes, c.LostSoftirqNs+o.LostSoftirqNs, c.LostReclaim+o.LostReclaim
}

// Since is what was added after before was read.
func (c NodeStallCPU) Since(before NodeStallCPU) NodeStallCPU {
	for i := range c.IdleNs {
		c.IdleNs[i] -= before.IdleNs[i]
		c.ThreadNs[i] -= before.ThreadNs[i]
	}
	c.KswapdWakes, c.LostSoftirqNs, c.LostReclaim = c.KswapdWakes-before.KswapdWakes, c.LostSoftirqNs-before.LostSoftirqNs, c.LostReclaim-before.LostReclaim
	return c
}

// NodeStallOpen is a reclaim that a thread is still in.
type NodeStallOpen struct {
	CgroupID uint64
	Memcg    bool
	For      time.Duration
}

// These mirror struct stall_open, reclaim_key and softirq_key.
type nodeStallOpen struct {
	At, Cgroup uint64
	Kind, _    uint32
}
type nodeReclaimKey struct {
	Cgroup     uint64
	Slot, Kind uint32
}
type nodeSoftirqKey struct{ Cgroup, Slot uint64 }
