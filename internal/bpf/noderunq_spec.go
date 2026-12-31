package bpf

import (
	"math/bits"
	"time"
)

// How long each cgroup waits for a CPU, and who has it meanwhile (#238), as
// programs/noderunq.bpf.c counts it. Build-tag-free: internal/node reads it in both builds.

// NodeRunqBuckets is how many a wait's histogram has: bucket 0 is under 2µs, bucket i the
// waits of [2^i, 2^(i+1)) µs, and the last those past them too.
const NodeRunqBuckets = 22

// NodeRunqThreshold is the shortest wait whose occupants are told.
const NodeRunqThreshold = time.Millisecond

// NodeRunqWait mirrors struct runq_wait: a cgroup's waits that ended in an interval.
type NodeRunqWait struct {
	Count uint64
	Ns    uint64
	Long  uint64 // ns of the waits of NodeRunqThreshold and over
	Hist  [NodeRunqBuckets]uint32
}

func (w *NodeRunqWait) add(o NodeRunqWait) {
	w.Count, w.Ns, w.Long = w.Count+o.Count, w.Ns+o.Ns, w.Long+o.Long
	for i, n := range o.Hist {
		w.Hist[i] += n
	}
}

// What a long wait was charged to that is no cgroup.
const (
	NodeRunqUnattributed uint64 = 0
	NodeRunqQuota        uint64 = 1<<64 - 1 // the waiter's own CPU quota, or one above it
)

// NodeRunqLost mirrors struct lost, since the programs were loaded.
type NodeRunqLost struct {
	Waits      uint64 // of a cgroup with no room for its row
	PairNs     uint64 // ns of long waits with no room for who ran
	FalseMarks uint64 // waits not measured: the task may have been asleep in them
	Unmarked   uint64 // moves of a task asleep with no room: such a wait may be counted
}

// NodeRunq is one cgroup's waits.
type NodeRunq struct {
	NodeRunqWait
	By map[uint64]uint64 // ns of Long by the cgroup that ran; and NodeRunqUnattributed, NodeRunqQuota
}

// These mirror struct runq_cfg, runq_key and runq_pair.
type nodeRunqCfg struct {
	Slot, Who uint32
	Threshold uint64
}
type nodeRunqKey struct{ Cgroup, Slot uint64 }
type nodeRunqPair struct{ Waiter, Occupant, Slot uint64 }

// NodeRunqBucket is a wait's bucket, by the program's rule.
func NodeRunqBucket(d time.Duration) int {
	return min(max(bits.Len64(uint64(d/time.Microsecond))-1, 0), NodeRunqBuckets-1)
}
