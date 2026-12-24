package bpf

import "errors"

// ErrKernelTooOld is a kernel without bpf_task_pt_regs, which the offcpu
// classifier (#228) and the waits iterator (#244) read a sleeping thread's
// syscall with. Those probes are unsupported there, which is a fact about the
// kernel, and not failed, which is something to fix.
var ErrKernelTooOld = errors.New("needs Linux 5.15 or later: this kernel has no bpf_task_pt_regs, which reads the syscall a thread sleeps in")
