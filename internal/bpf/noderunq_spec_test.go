package bpf

import (
	"testing"
	"time"
	"unsafe"
)

func TestNodeRunqRecords(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"runq_wait", unsafe.Sizeof(NodeRunqWait{}), 3*8 + NodeRunqBuckets*4},
		{"lost", unsafe.Sizeof(NodeRunqLost{}), 32},
		{"runq_cfg", unsafe.Sizeof(nodeRunqCfg{}), 16},
		{"runq_key", unsafe.Sizeof(nodeRunqKey{}), 16},
		{"runq_pair", unsafe.Sizeof(nodeRunqPair{}), 24},
		{"reclaim", unsafe.Sizeof(NodeReclaim{}), 16},
		{"stall_cpu", unsafe.Sizeof(NodeStallCPU{}), (1 + 2*NodeSoftirqs + 3) * 8},
		{"stall_open", unsafe.Sizeof(nodeStallOpen{}), 24},
		{"reclaim_key", unsafe.Sizeof(nodeReclaimKey{}), 16},
		{"softirq_key", unsafe.Sizeof(nodeSoftirqKey{}), 16},
		{"sum", unsafe.Sizeof(NodeBlockSum{}), 32},
		{"disk", unsafe.Sizeof(NodeBlockDisk{}), 32 + 4*NodeRunqBuckets},
		{"open", unsafe.Sizeof(nodeBlockOpen{}), 32},
		{"owner_key", unsafe.Sizeof(nodeBlockOwnerKey{}), 24},
		{"disk_key", unsafe.Sizeof(nodeBlockDiskKey{}), 16},
	} {
		if c.got != c.want {
			t.Errorf("struct %s is %d bytes, want %d", c.name, c.got, c.want)
		}
	}
}

func TestNodeRunqBucket(t *testing.T) {
	for d, want := range map[time.Duration]int{
		0: 0, 1999 * time.Nanosecond: 0, 2 * time.Microsecond: 1, 3999 * time.Nanosecond: 1,
		time.Millisecond: 9, 1024 * time.Microsecond: 10, 2 * time.Second: 20, time.Hour: NodeRunqBuckets - 1,
	} {
		if got := NodeRunqBucket(d); got != want {
			t.Errorf("%v is in bucket %d, want %d", d, got, want)
		}
	}
	w := NodeRunqWait{Count: 1, Ns: 2, Long: 3, Hist: [NodeRunqBuckets]uint32{4}}
	w.add(w)
	if w != (NodeRunqWait{Count: 2, Ns: 4, Long: 6, Hist: [NodeRunqBuckets]uint32{8}}) {
		t.Errorf("two of a CPU's rows: %+v", w)
	}
}
