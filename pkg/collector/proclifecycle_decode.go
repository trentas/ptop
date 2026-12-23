package collector

import (
	"fmt"
	"time"
)

// Decoder for the exec-lineage collector (#60). Build-tag-free so it compiles
// and is unit-tested on any OS (the fs_decode.go / signal_decode.go idiom). The
// kind constants mirror PROC_FORK/PROC_EXEC/PROC_EXIT in programs/proc.bpf.c.
const (
	procKindFork = 0
	procKindExec = 1
	procKindExit = 2
	procKindOOM  = 3
	procKindTerm = 4 // the first SIGTERM to a tracked process; never published
)

// The flags of an exit or OOM record: EXIT_* and OOM_COMPOSITION in
// programs/proc.bpf.c (#241).
const (
	exitGroupDead   = 1 << 0
	exitGroupDeadTP = 1 << 1
	exitTermSeen    = 1 << 2
	exitKillAfter   = 1 << 3
	oomComposition  = 1 << 4
)

// decodeExitStatus reads the wait-status encoding the kernel keeps in
// exit_code: the low 7 bits are the terminating signal (0 for an exit), 0x80
// says a core was dumped, and bits 8-15 are the exit status.
func decodeExitStatus(code int32, flags uint32, termNs uint64) *ExitStatus {
	e := &ExitStatus{
		LastThreadDerived: flags&exitGroupDeadTP == 0,
		TermSeen:          flags&exitTermSeen != 0,
		KilledAfterTerm:   flags&exitKillAfter != 0,
	}
	if e.TermSeen {
		e.TermToExit = time.Duration(termNs)
	}
	if sig := code & 0x7f; sig != 0 {
		e.Signo = sig
		e.Signal = signalName(sig)
		e.CoreDumped = code&0x80 != 0
	} else {
		e.Exited = true
		e.Status = (code >> 8) & 0xff
	}
	return e
}

// ExitStatusOfWait decodes a status ptop's own wait() read (#226): the
// command a tree capture ran. It is the encoding the kernel keeps in
// exit_code, so the probe's decoder reads it.
func ExitStatusOfWait(status uint32) *ExitStatus {
	return decodeExitStatus(int32(status), exitGroupDeadTP, 0)
}

// exitDedup keeps one process exit per process. Before 6.16 the last thread is
// derived from the thread count, and two threads exiting together can both
// read zero. A pid is not reused before its process is reaped, which is after
// every thread has exited, so a short memory is enough.
type exitDedup struct {
	seen map[int32]time.Time
}

const exitDedupFor = 10 * time.Second

func (d *exitDedup) first(tgid int32, now time.Time) bool {
	if d.seen == nil {
		d.seen = map[int32]time.Time{}
	}
	for k, t := range d.seen {
		if now.Sub(t) > exitDedupFor {
			delete(d.seen, k)
		}
	}
	if _, dup := d.seen[tgid]; dup {
		return false
	}
	d.seen[tgid] = now
	return true
}

// procKindName maps a raw kind to its symbolic verb, falling back to a numeric
// form so an unexpected value is never silently lost.
func procKindName(kind uint32) string {
	switch kind {
	case procKindFork:
		return "fork"
	case procKindExec:
		return "exec"
	case procKindExit:
		return "exit"
	case procKindOOM:
		return "oom_kill"
	default:
		return fmt.Sprintf("kind%d", kind)
	}
}

// decodeProcLifecycle builds a ProcLifecycleEvent from the raw fields of a
// proc_event record. ts is the wall-clock capture time (stamped by the collector
// when the event is drained — the kernel ts_ns is monotonic, not wall-clock).
// filename is only meaningful for exec; it is cleared for other kinds so a
// stale buffer can't leak into fork/exit events.
func decodeProcLifecycle(ts time.Time, kind uint32, pid, ppid int32, comm, filename []byte) ProcLifecycleEvent {
	e := ProcLifecycleEvent{
		Timestamp: ts,
		Kind:      procKindName(kind),
		PID:       pid,
		PPID:      ppid,
		Comm:      cstr(comm),
	}
	if kind == procKindExec {
		e.Filename = cstr(filename)
	}
	return e
}

// decodeExit adds what an exit record says about the process to e.
func decodeExit(e *ProcLifecycleEvent, tgid, code int32, flags uint32, termNs uint64) {
	e.TGID = tgid
	if flags&exitGroupDead != 0 {
		e.ProcessExit = true
		e.Exit = decodeExitStatus(code, flags, termNs)
	}
}

// decodeOOMVictim is the victim's memory, when the record carries it (6.9+).
func decodeOOMVictim(flags uint32, totalVM, anon, file, shmem, pgtables uint64, adj int32, uid uint32) *OOMVictimMemory {
	if flags&oomComposition == 0 {
		return nil
	}
	return &OOMVictimMemory{
		TotalVMKB: totalVM, AnonRSSKB: anon, FileRSSKB: file, ShmemRSSKB: shmem,
		PgTablesKB: pgtables, OOMScoreAdj: adj, UID: uid,
	}
}
