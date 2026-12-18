package collector

import (
	"testing"
	"time"
)

func TestProcKindName(t *testing.T) {
	cases := map[uint32]string{
		0: "fork", 1: "exec", 2: "exit", 3: "oom_kill", 7: "kind7",
	}
	for k, want := range cases {
		if got := procKindName(k); got != want {
			t.Errorf("procKindName(%d) = %q, want %q", k, got, want)
		}
	}
}

func TestDecodeProcLifecycle(t *testing.T) {
	ts := time.Now()
	comm := append([]byte("bash"), 0, 'x') // NUL-terminated, trailing garbage
	fname := append([]byte("/usr/bin/ls"), 0)

	fork := decodeProcLifecycle(ts, procKindFork, 4242, 7, comm, fname)
	if fork.Kind != "fork" || fork.PID != 4242 || fork.PPID != 7 {
		t.Errorf("fork = %+v", fork)
	}
	if fork.Comm != "bash" {
		t.Errorf("fork.Comm = %q, want bash", fork.Comm)
	}
	// Filename must NOT leak into a fork event even if a buffer is passed.
	if fork.Filename != "" {
		t.Errorf("fork.Filename = %q, want empty", fork.Filename)
	}

	exec := decodeProcLifecycle(ts, procKindExec, 4242, 0, comm, fname)
	if exec.Kind != "exec" || exec.Filename != "/usr/bin/ls" {
		t.Errorf("exec = %+v", exec)
	}

	exit := decodeProcLifecycle(ts, procKindExit, 4242, 0, comm, nil)
	if exit.Kind != "exit" || exit.Filename != "" {
		t.Errorf("exit = %+v", exit)
	}
	if !exit.Timestamp.Equal(ts) {
		t.Errorf("timestamp not preserved")
	}
}

// The wait-status encoding, the way the kernel keeps it in exit_code (#241).
func TestDecodeExitStatus(t *testing.T) {
	for _, c := range []struct {
		name  string
		code  int32
		flags uint32
		want  ExitStatus
	}{
		{"exit(3)", 3 << 8, exitGroupDeadTP, ExitStatus{Exited: true, Status: 3}},
		{"exit(0)", 0, exitGroupDeadTP, ExitStatus{Exited: true}},
		{"SIGKILL", 9, exitGroupDeadTP, ExitStatus{Signal: "SIGKILL", Signo: 9}},
		{"abort, core dumped", 6 | 0x80, exitGroupDeadTP, ExitStatus{Signal: "SIGABRT", Signo: 6, CoreDumped: true}},
		{"derived last thread", 0, 0, ExitStatus{Exited: true, LastThreadDerived: true}},
		{"SIGTERM then SIGKILL", 9, exitGroupDeadTP | exitTermSeen | exitKillAfter,
			ExitStatus{Signal: "SIGKILL", Signo: 9, TermSeen: true, TermToExit: 2 * time.Second, KilledAfterTerm: true}},
	} {
		got := decodeExitStatus(c.code, c.flags, uint64(2*time.Second))
		if *got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, *got, c.want)
		}
	}
}

// Only the last thread's exit carries how the process ended.
func TestDecodeExitOnlyForTheLastThread(t *testing.T) {
	thread := ProcLifecycleEvent{}
	decodeExit(&thread, 50, 9, exitGroupDeadTP, 0)
	if thread.ProcessExit || thread.Exit != nil || thread.TGID != 50 {
		t.Errorf("a thread's exit: %+v", thread)
	}
	proc := ProcLifecycleEvent{}
	decodeExit(&proc, 50, 3<<8, exitGroupDead|exitGroupDeadTP, 0)
	if !proc.ProcessExit || proc.Exit == nil || proc.Exit.Status != 3 {
		t.Errorf("a process's exit: %+v", proc)
	}
}

// Two threads of one process can both derive that they were the last; the
// process ended once.
func TestExitDedup(t *testing.T) {
	var d exitDedup
	now := time.Now()
	if !d.first(7, now) || d.first(7, now.Add(time.Millisecond)) {
		t.Error("the second claim of one process's exit was kept")
	}
	if !d.first(8, now) {
		t.Error("another process's exit was dropped")
	}
	if !d.first(7, now.Add(exitDedupFor+time.Second)) {
		t.Error("a pid reused long after was dropped")
	}
}

func TestDecodeOOMVictim(t *testing.T) {
	if v := decodeOOMVictim(0, 1, 2, 3, 4, 5, -100, 1000); v != nil {
		t.Errorf("a kernel before 6.9 gave %+v", v)
	}
	v := decodeOOMVictim(oomComposition, 1, 2, 3, 4, 5, -100, 1000)
	if v == nil || v.AnonRSSKB != 2 || v.ShmemRSSKB != 4 || v.OOMScoreAdj != -100 || v.UID != 1000 {
		t.Errorf("victim %+v", v)
	}
}
