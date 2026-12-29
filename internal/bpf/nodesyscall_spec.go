package bpf

import "time"

// Node mode's failed syscalls (#242), as programs/nodesyscall.bpf.c counts them.
// Build-tag-free: internal/node reads them in both builds.

// NodeSyscallCount is what a NodeAggregate of NodeSyscallError counts; its Errno
// is set too.
type NodeSyscallCount struct {
	Number uint32
	// OnFD: the call acts on an fd. FD is what that was: "" where the kernel
	// does not give a thread's arguments at the exit (before 5.15).
	OnFD     bool
	FD       string
	Nonblock bool // the fd was O_NONBLOCK
	// Compat: a 32-bit call, whose number is of another table.
	Compat bool
}

// nodeSyscallTripNs is what a call pays past the timed mean of the program: the
// kernel's part around it, less the reading of the clock that a timed run has in
// it. Measured on x86_64, 7.3: 25ns a call that worked, of which 16 are timed.
const nodeSyscallTripNs = 8

const (
	nodeSerrNonblock = 1 << 0
	nodeSerrFD       = 1 << 1
	nodeSerrCompat   = 1 << 2
)

// nodeSerrKey and nodeSerrVal mirror struct serr_key and struct serr_val.
type nodeSerrKey struct {
	Slot, CgroupID uint64
	Nr             uint32
	Err            uint16
	Class, Flags   uint8
}
type nodeSerrVal struct{ Count, First, Last uint64 }

func (k nodeSerrKey) aggregate(v nodeSerrVal, every time.Duration) NodeAggregate {
	a := NodeAggregate{
		Interval: time.Duration(k.Slot) * every, Kind: NodeSyscallError, CgroupID: k.CgroupID,
		Count: v.Count, First: time.Duration(v.First), Last: time.Duration(v.Last), Errno: int32(k.Err),
		Syscall: NodeSyscallCount{
			Number: k.Nr, OnFD: k.Flags&nodeSerrFD != 0, Nonblock: k.Flags&nodeSerrNonblock != 0, Compat: k.Flags&nodeSerrCompat != 0,
		},
	}
	if k.Class != 0 {
		a.Syscall.FD = FdClassName(uint32(k.Class))
	}
	return a
}
