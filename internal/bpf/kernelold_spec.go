package bpf

import "errors"

// ErrKernelTooOld is a kernel without bpf_task_pt_regs, which the offcpu
// classifier (#228) and the waits iterator (#244) read a sleeping thread's
// syscall with, and tlsmeta a goroutine (#215). Those probes are unsupported there, which is a fact about the
// kernel, and not failed, which is something to fix.
var ErrKernelTooOld = errors.New("needs Linux 5.15 or later: this kernel has no bpf_task_pt_regs, which reads a thread's registers in the kernel")
