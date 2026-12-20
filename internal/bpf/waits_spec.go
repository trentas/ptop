package bpf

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
