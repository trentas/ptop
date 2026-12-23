//go:build linux

package main

import (
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// exitLike ends ptop the way the command ended (#226), so whoever waits for
// ptop reads the command's status: its exit code, or the signal that killed
// it. 128+N is what a shell prints for a signal, and not what wait() reads:
// a supervisor that restarts on SIGKILL, or a CI runner that names the signal,
// would read an exit.
func exitLike(ps *os.ProcessState) {
	ws, ok := ps.Sys().(syscall.WaitStatus)
	switch {
	case !ok:
		os.Exit(ps.ExitCode())
	case ws.Exited():
		os.Exit(ws.ExitStatus())
	case ws.Signaled():
		dieOf(ws.Signal())
	}
	os.Exit(1)
}

// sigactiont is the kernel's struct sigaction for rt_sigaction(2). amd64 and
// arm64 both have sa_restorer, in this order.
type sigactiont struct {
	handler  uintptr
	flags    uint64
	restorer uintptr
	mask     uint64
}

// dieOf kills ptop with sig. The Go runtime keeps a handler on every signal,
// and on a fatal one it prints a traceback first, so the default action is put
// back with the raw call. The signal is then sent to this thread, which has it
// unblocked.
//
// ptop dumps no core of its own: the command's was the command's. A limit of
// 0 is not enough for that. A core_pattern that pipes to a handler, which is
// systemd-coredump's, ignores the limit, except for 1, which the kernel reads
// as "do not dump" (do_coredump). A file pattern writes nothing under a page.
func dieOf(sig syscall.Signal) {
	runtime.LockOSThread()
	signal.Reset(sig)
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 1, Max: 1})
	act := sigactiont{} // SIG_DFL
	_, _, _ = unix.RawSyscall6(unix.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(&act)), 0, 8, 0, 0)
	var set unix.Sigset_t
	n := uint(sig) - 1
	set.Val[n/64] |= 1 << (n % 64)
	_ = unix.PthreadSigmask(unix.SIG_UNBLOCK, &set, nil)
	_ = unix.Tgkill(unix.Getpid(), unix.Gettid(), sig)
	// A signal whose default does not end a process cannot have killed the
	// command. Should one get here, it is said the shell's way.
	os.Exit(128 + int(sig))
}
