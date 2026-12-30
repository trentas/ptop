//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/oom"
)

// ProcLifecycleEBPFCollector consumes the sched fork/exec/exit ring buffer of
// the eBPF proc tracer and publishes one ProcLifecycleEvent per event in the
// target's descendant subtree (#60). There is no /proc fallback and no
// simulation — lineage is surfaced only when eBPF can attach the tracepoints.
type ProcLifecycleEBPFCollector struct {
	tracer *bpf.ProcTracer
	ch     chan interface{}
	stop   chan struct{}

	// gaps are the tracer's, taken at Start: Stop clears the tracer.
	gaps []string

	oom   *oom.Judge // whose limit an OOM kill enforced (#241)
	dedup exitDedup  // one process exit per process

	// grace is where the target's waits between its SIGTERM and its exit
	// come from, nil without the offcpu probe (#241). mark is the reading
	// at the SIGTERM; only readLoop touches it.
	grace atomic.Pointer[graceLink]
	mark  *graceMark
}

// graceFrom reads the target's grace-window waits from src. The Set calls it
// once both collectors run.
func (c *ProcLifecycleEBPFCollector) graceFrom(src graceSource, withheld func() bool) {
	c.grace.Store(&graceLink{src: src, withheld: withheld})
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
	c.oom = oom.New(cgroupRoot, monotonicNs)
	if cg, err := CgroupOf(pid); err == nil {
		c.oom.SawTask(int32(pid), cg)
	}
	c.run(tracer)
	return nil
}

// StartTree follows a command's tree (#226): every task in cgroup, the
// cgroup the command is about to be started in. It is empty now, so there is
// no chain to read yet: each task's is read at its fork or exec, as for any
// task of a subtree in a cgroup of its own.
func (c *ProcLifecycleEBPFCollector) StartTree(cgroup string) error {
	tracer, err := bpf.OpenProcTracerTree(cgroup)
	if err != nil {
		return fmt.Errorf("proc lifecycle eBPF: %w", err)
	}
	c.oom = oom.New(cgroupRoot, monotonicNs)
	// A tree is fork and exec bursts by design: the selftest's script makes
	// ~150 records in ~100ms, and a build makes thousands. The 64 slots a
	// pid target gets keep 48 of them for events, and a bus that falls behind
	// for a moment then sheds them (counted, #272). Subscribe has not been
	// called yet: the Set subscribes after Start.
	c.ch = make(chan interface{}, lifecycleTreeQueue)
	c.run(tracer)
	return nil
}

// lifecycleTreeQueue is the lifecycle collector's queue in a tree (#226).
const lifecycleTreeQueue = 4096

// StartTreeTracked follows a command's tree in the kernel (#226): m is the
// tree, which this probe keeps and every other probe filters on. It is empty
// until the command's exec. As in a cgroup of its own, each task's cgroup
// chain is read at its fork or exec.
func (c *ProcLifecycleEBPFCollector) StartTreeTracked(m *bpf.TreeMembers) error {
	tracer, err := bpf.OpenProcTracerTracking(m)
	if err != nil {
		return fmt.Errorf("proc lifecycle eBPF: %w", err)
	}
	c.oom = oom.New(cgroupRoot, monotonicNs)
	c.ch = make(chan interface{}, lifecycleTreeQueue)
	c.run(tracer)
	return nil
}

// TreeCensus counts the processes of a tree followed in the kernel that run
// now (#226). Read when the command has exited: what outlived it.
func (c *ProcLifecycleEBPFCollector) TreeCensus() (int, error) {
	t := c.tracer
	if t == nil {
		return 0, errors.New("proc lifecycle eBPF: not running")
	}
	return t.TreeCensus()
}

func (c *ProcLifecycleEBPFCollector) run(tracer *bpf.ProcTracer) {
	c.tracer = tracer
	c.gaps = tracer.Missing
	// tracer is passed explicitly (not read from the field) so Stop()'s
	// `c.tracer = nil` can't race these goroutines; Close() shuts the
	// ring-buffer reader, unblocking Next with io.EOF.
	go c.readLoop(tracer)
	go c.lostLoop(tracer)
}

// lostEvery is how often the probe's losses are read (#226).
const lostEvery = time.Second

// lostLoop publishes what the probe could not record, every second, from
// the attach: a reading of zeros is a measurement, and a consumer
// differences two.
func (c *ProcLifecycleEBPFCollector) lostLoop(tracer *bpf.ProcTracer) {
	t := time.NewTicker(lostEvery)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		l, err := tracer.Lost()
		if err != nil {
			continue // closed under us, or a transient read
		}
		publish(c.ch, LifecycleLost{Timestamp: time.Now(), RingLost: l.Ring, Untracked: l.Untracked})
	}
}

func (c *ProcLifecycleEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *ProcLifecycleEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// CoverageGaps names the events that did not attach and what goes unseen
// without each (#210, #241). The lineage runs without them, partial: an exit
// or an OOM kill nothing saw would read as one that did not happen.
func (c *ProcLifecycleEBPFCollector) CoverageGaps() []string { return c.gaps }

// lifecycleHold, while set, makes every lifecycle collector wait before it
// processes its next record. The selftest plants with it the orders a loaded
// host makes by chance: a victim reaped, or a cgroup's counter raised, before
// the collector reads the record (#265).
var lifecycleHold atomic.Pointer[chan struct{}]

// HoldLifecycleForSelftest holds the lifecycle collectors' records from now
// until release is called. Records keep arriving in the ring meanwhile.
func HoldLifecycleForSelftest() (release func()) {
	ch := make(chan struct{})
	lifecycleHold.Store(&ch)
	var once sync.Once
	return func() {
		once.Do(func() {
			lifecycleHold.Store(nil)
			close(ch)
		})
	}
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
		if h := lifecycleHold.Load(); h != nil {
			select {
			case <-*h:
			case <-c.stop:
				return
			}
		}
		now := time.Now()
		if rec.Kind == procKindTerm {
			c.termRecord(tracer, rec)
			continue
		}
		if rec.Kind == procKindOOM {
			publish(c.ch, c.oomKill(now, rec))
			continue
		}
		if rec.Kind == procKindFork || rec.Kind == procKindExec {
			// A task of the subtree in a cgroup of its own: read its chain
			// now, so an OOM in it later has a reading to compare with, and
			// remember where it was, for a victim reaped before its OOM
			// record is read (#265).
			if cg, err := CgroupOf(int(rec.PID)); err == nil {
				c.oom.SawTask(rec.PID, cg)
			}
		}
		if rec.Kind == procKindExit {
			// The leader's pid is the process's, and the OOM killer marks its
			// victim after it has sent the SIGKILL: the leader can be gone by
			// then, with the process still there.
			if rec.PID != rec.TGID {
				c.oom.ForgetTask(rec.PID)
			}
			if rec.Flags&exitGroupDead != 0 {
				c.oom.ForgetTask(rec.TGID)
			}
		}
		ev := decodeProcLifecycle(now, rec.Kind, rec.PID, rec.PPID,
			rec.Comm[:], rec.Filename[:])
		if rec.Kind == procKindExit {
			decodeExit(&ev, rec.TGID, rec.ExitCode, rec.Flags, rec.TermNs)
			if ev.ProcessExit && !c.dedup.first(ev.TGID, now) {
				ev.ProcessExit, ev.Exit = false, nil // a second thread that read zero
			}
			if ev.ProcessExit && rec.TGID == tracer.TargetTGID {
				c.graceExit(ev.Exit)
			}
		}
		publish(c.ch, ev)
	}
}

// termRecord takes the reading that opens the target's grace window. A
// SIGTERM to another process of the subtree is noted in the kernel only:
// offcpu follows the target alone.
func (c *ProcLifecycleEBPFCollector) termRecord(tracer *bpf.ProcTracer, rec bpf.ProcRecord) {
	l := c.grace.Load()
	if l == nil || rec.PID != tracer.TargetTGID {
		return
	}
	if m, err := l.src.graceMark(rec.TsNs); err == nil {
		c.mark = m
	} else {
		fmt.Fprintf(os.Stderr, "lifecycle: the grace window's waits are not read: %v\n", err)
	}
}

// graceExit puts the window's waits on the target's exit, when its SIGTERM
// had a reading.
func (c *ProcLifecycleEBPFCollector) graceExit(e *ExitStatus) {
	m := c.mark
	c.mark = nil
	l := c.grace.Load()
	if m == nil || l == nil || e == nil || !e.TermSeen || l.withheld() {
		return
	}
	g, err := l.src.graceWaits(m)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lifecycle: the grace window's waits are not read: %v\n", err)
		return
	}
	e.GraceWaits = g
}

// oomKill judges an OOM record against the cgroup files. The victim's cgroup
// is read from its /proc entry, there until the victim is reaped, which a
// collector behind its ring can miss. Then the cgroup its fork or exec showed
// stands in, and failing that nothing does. The target's cgroup used to, and a
// victim in a cgroup of its own read "global" (#265).
func (c *ProcLifecycleEBPFCollector) oomKill(now time.Time, rec bpf.ProcRecord) OOMKill {
	var k OOMKill
	if cg, firstHand, ok := c.oom.VictimCgroup(rec.PID, CgroupOf); ok {
		v := c.oom.Judge(cg, firstHand, rec.TsNs)
		k = OOMKill{Scope: OOMScope(v.Scope), LimitCgroup: v.LimitCgroup, LimitBytes: v.LimitBytes, GroupKill: v.GroupKill}
		if v.Memory != nil {
			m := OOMCgroupMemory(*v.Memory)
			k.Cgroup = &m
		}
	}
	k.Timestamp = now
	k.PID = rec.PID
	k.Comm = cstr(rec.Comm[:])
	k.Victim = decodeOOMVictim(rec.Flags, rec.TotalVM, rec.AnonRSS, rec.FileRSS,
		rec.ShmemRSS, rec.PgTables, rec.OOMAdj, rec.UID)
	return k
}
