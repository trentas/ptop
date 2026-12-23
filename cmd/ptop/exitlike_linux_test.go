//go:build linux

package main

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// ptop exits as its command did (#226): whoever waits for ptop reads the
// command's own wait status, the signal included. Each script runs once under
// a shell directly and once through exitLike in a child test binary, and the
// two statuses must be the same, but for the core flag: ptop dumps none.
func TestExitLikePassesTheStatusThrough(t *testing.T) {
	// No core from the shells killed here either: a limit of 1 stops a piped
	// core_pattern too (see dieOf). Children inherit it.
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err == nil {
		quiet := lim
		quiet.Cur = 1
		if quiet.Max < 1 {
			quiet.Max = 1
		}
		if unix.Setrlimit(unix.RLIMIT_CORE, &quiet) == nil {
			defer func() { _ = unix.Setrlimit(unix.RLIMIT_CORE, &lim) }()
		}
	}
	for _, script := range []string{
		"exit 0",
		"exit 7",
		"exit 255",
		"kill -TERM $$",
		"kill -INT $$",
		"kill -HUP $$",
		"kill -KILL $$",
		"kill -QUIT $$",
		"kill -SEGV $$",
		"kill -ABRT $$",
		"kill -PIPE $$",
		"kill -USR1 $$",
	} {
		direct := exec.Command("/bin/sh", "-c", script)
		_ = direct.Run()
		want := direct.ProcessState.Sys().(syscall.WaitStatus)

		via := exec.Command(os.Args[0])
		via.Env = append(os.Environ(), exitLikeEnv+"="+script)
		_ = via.Run()
		got := via.ProcessState.Sys().(syscall.WaitStatus)

		if got.Exited() != want.Exited() || got.Signaled() != want.Signaled() ||
			got.ExitStatus() != want.ExitStatus() || got.Signal() != want.Signal() {
			t.Errorf("%q: through exitLike %#x (exited %v status %d signal %v), directly %#x (exited %v status %d signal %v)",
				script, uint32(got), got.Exited(), got.ExitStatus(), got.Signal(),
				uint32(want), want.Exited(), want.ExitStatus(), want.Signal())
		}
		if got.CoreDump() {
			t.Errorf("%q: ptop dumped a core of its own", script)
		}
	}
}
