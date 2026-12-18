//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// ProcLifecycleEBPFCollector consumes the sched fork/exec/exit ring buffer of
// the eBPF proc tracer and publishes one ProcLifecycleEvent per event in the
// target's descendant subtree (#60). There is no /proc fallback and no
// simulation — lineage is surfaced only when eBPF can attach the tracepoints.
type ProcLifecycleEBPFCollector struct {
	tracer *bpf.ProcTracer
	ch     chan interface{}
	stop   chan struct{}

	pid   int       // the target, in ptop's pid namespace
	oom   *oomJudge // whose limit an OOM kill enforced (#241)
	dedup exitDedup // one process exit per process
}

func NewProcLifecycleEBPFCollector() *ProcLifecycleEBPFCollector {
	return &ProcLifecycleEBPFCollector{
		// Buffered for fork/exec storms; the sender drops on overflow.
		ch:   make(chan interface{}, 64),
		stop: make(chan struct{}),
	}
}

func (c *ProcLifecycleEBPFCollector) Start(pid int) error {
	tracer, err := bpf.OpenProcTracer(pid)
	if err != nil {
		return fmt.Errorf("proc lifecycle eBPF: %w", err)
	}
	c.tracer = tracer
	c.pid = pid
	c.oom = newOOMJudge(cgroupRoot)
	if cg, err := CgroupOf(pid); err == nil {
		c.oom.baseline(cg)
	}
	// tracer is passed explicitly (not read from the field) so Stop()'s
	// `c.tracer = nil` can't race this goroutine; Close() shuts the ring-buffer
	// reader, unblocking Next with io.EOF.
	go c.readLoop(tracer)
	return nil
}

func (c *ProcLifecycleEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *ProcLifecycleEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// Caveat names the additions that did not attach (#241): the lineage runs
// without them.
func (c *ProcLifecycleEBPFCollector) Caveat() string {
	if c.tracer == nil || len(c.tracer.Missing) == 0 {
		return ""
	}
	return "not attached: " + strings.Join(c.tracer.Missing, ", ")
}

// readLoop drains the lifecycle ring buffer, decoding each record into a
// ProcLifecycleEvent and publishing it. It exits on io.EOF (tracer closed). A
// garbled record is logged-by-skip. Sends are non-blocking: under backpressure
// events are dropped, consistent with every other collector.
func (c *ProcLifecycleEBPFCollector) readLoop(tracer *bpf.ProcTracer) {
	if tracer == nil {
		return
	}
	for {
		rec, err := tracer.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			continue // transient (short/garbled record) — keep reading
		}
		now := time.Now()
		if rec.Kind == procKindOOM {
			publish(c.ch, c.oomKill(now, rec))
			continue
		}
		if rec.Kind == procKindFork || rec.Kind == procKindExec {
			// A task of the subtree in a cgroup of its own: read its chain
			// now, so an OOM in it later has a reading to compare with.
			if cg, err := CgroupOf(int(rec.PID)); err == nil {
				c.oom.baselineNew(cg)
			}
		}
		ev := decodeProcLifecycle(now, rec.Kind, rec.PID, rec.PPID,
			rec.Comm[:], rec.Filename[:])
		if rec.Kind == procKindExit {
			decodeExit(&ev, rec.TGID, rec.ExitCode, rec.Flags, rec.TermNs)
			if ev.ProcessExit && !c.dedup.first(ev.TGID, now) {
				ev.ProcessExit, ev.Exit = false, nil // a second thread that read zero
			}
		}
		publish(c.ch, ev)
	}
}

// oomKill judges an OOM record against the cgroup files. The victim's cgroup
// is read from its /proc entry, which is still there: the kill is not yet
// delivered. Should the victim be gone, the target's cgroup stands in.
func (c *ProcLifecycleEBPFCollector) oomKill(now time.Time, rec bpf.ProcRecord) OOMKill {
	cg, err := CgroupOf(int(rec.PID))
	if err != nil {
		cg, _ = CgroupOf(c.pid)
	}
	k := c.oom.judge(cg)
	k.Timestamp = now
	k.PID = rec.PID
	k.Comm = cstr(rec.Comm[:])
	k.Victim = decodeOOMVictim(rec.Flags, rec.TotalVM, rec.AnonRSS, rec.FileRSS,
		rec.ShmemRSS, rec.PgTables, rec.OOMAdj, rec.UID)
	return k
}
