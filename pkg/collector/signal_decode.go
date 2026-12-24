package collector

import (
	"fmt"
	"time"
)

// signalNames maps the standard signal numbers (1..31, shared across the arches
// ptop targets) to their symbolic names. Real-time signals and anything else
// fall back to a numeric form so the value is never lost. Kept here (not derived
// from x/sys/unix) so it compiles and is unit-tested on any OS, not only the
// linux+ebpf lane — the same split network_error.go/fs_decode.go use.
var signalNames = map[int32]string{
	1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP",
	6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 9: "SIGKILL", 10: "SIGUSR1",
	11: "SIGSEGV", 12: "SIGUSR2", 13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM",
	16: "SIGSTKFLT", 17: "SIGCHLD", 18: "SIGCONT", 19: "SIGSTOP", 20: "SIGTSTP",
	21: "SIGTTIN", 22: "SIGTTOU", 23: "SIGURG", 24: "SIGXCPU", 25: "SIGXFSZ",
	26: "SIGVTALRM", 27: "SIGPROF", 28: "SIGWINCH", 29: "SIGIO", 30: "SIGPWR",
	31: "SIGSYS",
}

// signalName renders a signal number as its symbolic name, the real-time band
// as SIGRTMIN+n, and anything else as SIG<n>.
func signalName(signo int32) string {
	if n, ok := signalNames[signo]; ok {
		return n
	}
	if signo >= 34 && signo <= 64 {
		return fmt.Sprintf("SIGRTMIN+%d", signo-34)
	}
	return fmt.Sprintf("SIG%d", signo)
}

// si_code values (include/uapi/asm-generic/siginfo.h). A negative code is
// set by a process's own call; a positive one by the kernel, its meaning per
// signal.
const (
	siUser    = 0
	siKernel  = 0x80
	siQueue   = -1
	siTimer   = -2
	siMesgq   = -3
	siAsyncio = -4
	siSigio   = -5
	siTkill   = -6
	siAsyncnl = -60
)

// SignalName is signo's name, as the signal events carry it. Node mode (#234)
// reads the same records with no collector.
func SignalName(signo int32) string { return signalName(signo) }

// SignalSenderOf decides who sent a signal, as the signal events do.
func SignalSenderOf(signo, code int32, senderTGID, targetTGID uint32) SignalSender {
	return signalSender(signo, code, senderTGID, targetTGID)
}

// signalSender decides who sent a signal, si_code first (#241). senderTGID is
// the current task's process at generation, targetTGID the receiver's.
func signalSender(signo, code int32, senderTGID, targetTGID uint32) SignalSender {
	switch code {
	case siKernel, siTimer, siMesgq, siAsyncio, siSigio, siAsyncnl:
		// Raised by the kernel on its own behalf. The current task ran the
		// allocation, the interrupt or the timer, and sent nothing.
		return SignalSenderKernel
	}
	if code > 0 {
		switch signo {
		case 4, 5, 7, 8, 11, 31: // SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS
			return SignalSenderSelf // a fault of the target's own instruction
		case 17: // SIGCHLD: the child, in its own exit
			return SignalSenderProcess
		default: // SIGIO/SIGPOLL bands, and what else the kernel numbers
			return SignalSenderKernel
		}
	}
	if senderTGID == targetTGID {
		return SignalSenderSelf
	}
	return SignalSenderProcess
}

// decodeSignal builds a SignalEvent from the raw fields of a sig_event record.
// ts is the wall-clock capture time (stamped by the collector when the event is
// drained — the kernel ts_ns is monotonic, not wall-clock). A signal the kernel
// raised names no sender: the current task did not send it.
func decodeSignal(ts time.Time, signo, senderPID, targetTID, code, result int32, comm []byte, senderCgroup uint64, targetTGID uint32) SignalEvent {
	e := SignalEvent{
		Timestamp:  ts,
		Signal:     signalName(signo),
		Signo:      signo,
		SenderPID:  senderPID,
		SenderComm: cstr(comm),
		TargetTID:  targetTID,
		Code:       code,
		Result:     result,
		Sender:     signalSender(signo, code, uint32(senderPID), targetTGID),
	}
	if e.Sender == SignalSenderKernel {
		e.SenderPID, e.SenderComm = 0, ""
	} else {
		e.SenderCgroupID = senderCgroup
	}
	return e
}
