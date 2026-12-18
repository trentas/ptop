package collector

import (
	"testing"
	"time"
)

func TestSignalName(t *testing.T) {
	cases := map[int32]string{
		1:  "SIGHUP",
		9:  "SIGKILL",
		11: "SIGSEGV",
		13: "SIGPIPE",
		15: "SIGTERM",
		34: "SIGRTMIN+0",
		40: "SIGRTMIN+6",
		// Out of the known + RT bands → numeric fallback (never lost).
		99: "SIG99",
	}
	for signo, want := range cases {
		if got := signalName(signo); got != want {
			t.Errorf("signalName(%d) = %q, want %q", signo, got, want)
		}
	}
}

func TestDecodeSignal(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	comm := make([]byte, 16)
	copy(comm, "bash")

	se := decodeSignal(ts, 13, 4242, 99, 0, 1, comm, 77, 99)
	if se.Signal != "SIGPIPE" || se.Signo != 13 {
		t.Errorf("Signal/Signo = %q/%d, want SIGPIPE/13", se.Signal, se.Signo)
	}
	if se.SenderPID != 4242 {
		t.Errorf("SenderPID = %d, want 4242", se.SenderPID)
	}
	if se.SenderComm != "bash" {
		t.Errorf("SenderComm = %q, want bash", se.SenderComm)
	}
	if se.TargetTID != 99 {
		t.Errorf("TargetTID = %d, want 99", se.TargetTID)
	}
	if se.Code != 0 || se.Result != 1 {
		t.Errorf("Code/Result = %d/%d, want 0/1", se.Code, se.Result)
	}
	if !se.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %v, want %v", se.Timestamp, ts)
	}
}

// Who sent a signal is decided by si_code first (#241): a kernel-raised one
// names no sender, whatever task was current.
func TestSignalSender(t *testing.T) {
	const target, other = 100, 200
	for _, c := range []struct {
		name        string
		signo, code int32
		sender      uint32
		want        SignalSender
	}{
		{"OOM kill, current is the allocating task", 9, siKernel, other, SignalSenderKernel},
		{"OOM kill of itself", 9, siKernel, target, SignalSenderKernel},
		{"a POSIX timer", 14, siTimer, other, SignalSenderKernel},
		{"SIGIO band", 29, 1, other, SignalSenderKernel},
		{"a segfault", 11, 1, target, SignalSenderSelf},
		{"seccomp", 31, 1, target, SignalSenderSelf},
		{"kill from another process", 15, siUser, other, SignalSenderProcess},
		{"tgkill from its own runtime", 23, siTkill, target, SignalSenderSelf},
		{"sigqueue from another", 10, siQueue, other, SignalSenderProcess},
		{"a child's exit", 17, 1, other, SignalSenderProcess},
	} {
		if got := signalSender(c.signo, c.code, c.sender, target); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	comm := append([]byte("allocator"), 0)
	e := decodeSignal(time.Now(), 9, other, target, siKernel, 0, comm, 1234, target)
	if e.SenderPID != 0 || e.SenderComm != "" || e.SenderCgroupID != 0 {
		t.Errorf("a kernel-raised SIGKILL names %d/%q/%d, want nothing", e.SenderPID, e.SenderComm, e.SenderCgroupID)
	}
	e = decodeSignal(time.Now(), 15, other, target, siUser, 0, comm, 1234, target)
	if e.Sender != SignalSenderProcess || e.SenderPID != other || e.SenderCgroupID != 1234 {
		t.Errorf("a kill names %+v", e)
	}
}
