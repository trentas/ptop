package bpf

import "errors"

// waitsSocketsMinKernel is what the socket list needs: a task_file iterator
// linked to one process.
const waitsSocketsMinKernel = "6.1"

// ErrNoScopedIterator is a kernel that links no iterator to one process.
var ErrNoScopedIterator = errors.New("this kernel takes no process to iterate (" + waitsSocketsMinKernel + "+)")

// WaitsTask mirrors `struct waits_task` in programs/waits.bpf.c 1:1: one thread
// of the target as the task iterator saw it (#244).
type WaitsTask struct {
	TID   uint32 // inside the target's pid namespace: tid_state's key
	State uint32 // task->__state
	Flags uint32 // WaitsFlag*
	Nr    int32  // the syscall it is in, or -1
	Args  [3]uint64
	PC    uint64
	SP    uint64
	FP    uint64
	LR    uint64 // arm64's link register; 0 on x86
	Comm  [16]byte
	// Jiffies is the kernel's tick count when the record was written: with
	// the time ptop read it, what tells a jiffy's length (WaitsSock's stamps).
	Jiffies uint64
	// Switches is how often the thread was switched out. Asleep in two readings
	// with the same count, it slept from one to the other.
	Switches uint64
}

// WaitsFlagIOWait is set when the kernel accounts the thread's sleep as I/O
// wait (in_iowait).
const WaitsFlagIOWait = 0x1

// The bits of task->__state a snapshot reads. TASK_RUNNING is 0: on a CPU, or
// runnable and waiting for one.
const (
	TaskInterruptible   = 0x1
	TaskUninterruptible = 0x2
	TaskStopped         = 0x4
	TaskTraced          = 0x8
)

// Asleep says the thread is off a CPU and not runnable: a wait, not a turn
// in the run queue.
func (t WaitsTask) Asleep() bool {
	return t.State&(TaskInterruptible|TaskUninterruptible|TaskStopped|TaskTraced) != 0
}

// Name is the thread's comm.
func (t WaitsTask) Name() string {
	n := 0
	for n < len(t.Comm) && t.Comm[n] != 0 {
		n++
	}
	return string(t.Comm[:n])
}

// WaitsSock mirrors `struct waits_sock` in programs/waits.bpf.c 1:1: one TCP
// socket the target holds an fd to, with the stamps and sequence numbers the
// kernel keeps on it (#244). The stamps are jiffies truncated to 32 bits, as
// the kernel keeps them (tcp_jiffies32); Jiffies is the tick count when the
// record was written, so each reads as an age.
type WaitsSock struct {
	FD          uint32
	Family      uint16 // AF_INET or AF_INET6
	State       uint8  // TCPEstablished, TCPListen…
	Retransmits uint8  // RTOs since the peer last acknowledged new data
	Sport       uint16 // host order
	Dport       uint16 // host order
	LsndTime    uint32 // the last data segment sent, retransmissions included
	LrcvTime    uint32 // the last data segment received
	RcvTstamp   uint32 // the last ACK received
	SndUna      uint32 // the first byte sent and not acknowledged
	SndNxt      uint32 // the next byte to send
	WriteSeq    uint32 // the next byte the target writes
	CopiedSeq   uint32 // the next byte the target reads
	RcvNxt      uint32 // the next byte expected from the peer
	DataSegsIn  uint32
	DataSegsOut uint32
	Saddr       [16]byte // an IPv4 address in the first 4 bytes
	Daddr       [16]byte
	SndWl1      uint32 // the sequence of the peer's segment that last moved the ack or the window
	Ino         uint64 // the socket's inode
	Jiffies     uint64
}

// The TCP states a snapshot reads (include/net/tcp_states.h).
const (
	TCPEstablished = 1
	TCPListen      = 10
)
