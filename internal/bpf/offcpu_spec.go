package bpf

// The offcpu probe's records (#228), build-tag-free so the collector's reason
// table tests on every platform. The layouts mirror programs/threads.bpf.h and
// threads.bpf.c.

// OffCPUClass is what the classifier (offcpu.bpf.c) recorded about a sleeping
// thread: the syscall it sleeps in, the class of the fd a read or write waits
// on, and three flags. 0 is a wait the classifier did not see begin.
type OffCPUClass uint32

const (
	offCPUNRMask    = 0xffff
	offCPUNoSyscall = 0xffff
	offCPUFDShift   = 16
	offCPUFDMask    = 0xf

	OffCPUFlagIOWait          OffCPUClass = 1 << 20 // the kernel accounts the sleep as I/O wait
	OffCPUFlagUninterruptible OffCPUClass = 1 << 21 // D at the switch-out
	OffCPUFlagStopped         OffCPUClass = 1 << 22 // T or t at the switch-out
	OffCPUClassified          OffCPUClass = 1 << 31 // set on every class the classifier wrote

	// OffCPUClassFull is where the kernel charges a wait whose class found no
	// room in offcpu_classes. No class the classifier writes sets bits 23-30.
	OffCPUClassFull OffCPUClass = 0xffffffff
)

// The stack field when it holds no stack id.
const (
	OffCPUStackNone int32 = -1 // none was due: a futex wait or a stop, or the wait is unclassified
	OffCPUStackLost int32 = -2 // one was due and the walk failed, or the stack map refused it
)

// OffCPUBuckets is the histogram's bucket count: bucket i holds the waits of
// [2^i, 2^(i+1)) µs, bucket 0 those under 2 µs, the last everything longer.
const OffCPUBuckets = 32

// Syscall is the syscall the thread slept in, and false when it slept outside
// one (a page fault) or the class is not the classifier's.
func (c OffCPUClass) Syscall() (int, bool) {
	if c&OffCPUClassified == 0 || c == OffCPUClassFull {
		return 0, false
	}
	nr := int(c & offCPUNRMask)
	if nr == offCPUNoSyscall {
		return 0, false
	}
	return nr, true
}

// FDClass is the FD_CLASS_* of the fd a read or write waited on, 0 for any
// other wait. FdClassName names it.
func (c OffCPUClass) FDClass() uint32 {
	if c&OffCPUClassified == 0 || c == OffCPUClassFull {
		return 0
	}
	return uint32(c>>offCPUFDShift) & offCPUFDMask
}

// Has reports whether every flag in f is set on a class the classifier wrote.
func (c OffCPUClass) Has(f OffCPUClass) bool {
	return c&OffCPUClassified != 0 && c != OffCPUClassFull && c&f == f
}

// The fd classes offcpu.bpf.c tells waits apart by (FD_CLASS_* in
// fdfile.bpf.h; FdClassName has them all).
const (
	FdClassAnon   = 1
	FdClassSocket = 2
	FdClassPipe   = 3
	FdClassFile   = 4
	FdClassChar   = 5
	FdClassOther  = 6
)

// OffCPUClassStat mirrors `struct offcpu_stat`: every wait of one class that
// ended since the probe started.
type OffCPUClassStat struct {
	Count         uint64
	SumNs         uint64
	Bucket        [OffCPUBuckets]uint64
	LostCount     uint64 // a stack was due, and the walk failed or the map refused it
	LostNs        uint64
	OverflowCount uint64 // a stack was taken and offcpu_sites had no room for it
	OverflowNs    uint64
}

// OffCPUSiteKey mirrors `struct offcpu_site_key`.
type OffCPUSiteKey struct {
	Class OffCPUClass
	Stack int32
}

// OffCPUSiteStat mirrors `struct offcpu_site`.
type OffCPUSiteStat struct {
	Count uint64
	SumNs uint64
}

// OffCPUOpen is a wait that has not ended at the reading: a thread asleep
// since At-Ns. The kernel charges it when it ends; until then a reader adds
// it, the way ThreadsTracer.Totals adds the open interval (#150).
type OffCPUOpen struct {
	TID   uint32 // the target's namespace-local tid
	Class OffCPUClass
	Stack int32
	Ns    uint64
	Copy  uint64 // the copy of its stack (#221), 0 for none
}

// OffCPUReading is the probe's maps at one moment: the ended waits by class
// and by (class, stack), and the waits still open.
type OffCPUReading struct {
	Classes map[OffCPUClass]OffCPUClassStat
	Sites   map[OffCPUSiteKey]OffCPUSiteStat
	Open    []OffCPUOpen
	// Copies is the waits that ended whose stack was copied (#221): how long
	// each lasted, by the copy's id. ForgetOffCPUCopies drops them.
	Copies map[uint64]uint64
	// Known is every tid the threads program has an entry for: a thread
	// switched out at least once since the attach.
	Known map[uint32]bool
	// At is CLOCK_MONOTONIC when tid_state was read.
	At uint64
}
