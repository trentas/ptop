//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/trentas/ptop/internal/bpf"
)

// DBEBPFCollector publishes DBStatements every second (#213).
type DBEBPFCollector struct {
	tracer  *bpf.DBTracer
	attach  string
	onPush  bool   // every uprobe is on a push
	pid     int    // 0 in cgroup mode
	cgroup  string // its directory
	listCap int
	ch      chan interface{}
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once

	mu  sync.Mutex
	agg *dbStatementAgg
}

const dbInterval = time.Second

func NewDBEBPFCollector() *DBEBPFCollector {
	return &DBEBPFCollector{listCap: dbListCap, ch: make(chan interface{}, 8), stop: make(chan struct{})}
}

// SetListCap raises the templates listed (0: the default).
func (c *DBEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = max(n, dbListCap)
	}
}

// Start returns an error that is bpf.ErrNoDatabase for a target that is no server it knows.
func (c *DBEBPFCollector) Start(pid int) error {
	c.pid = pid
	return c.start(bpf.TargetPID(pid))
}

func (c *DBEBPFCollector) StartCgroup(spec string) error {
	c.cgroup, _, _ = bpf.ResolveCgroupSpec(spec)
	return c.start(bpf.TargetCgroup(spec))
}

func (c *DBEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

func (c *DBEBPFCollector) start(target bpf.Target) error {
	t, err := bpf.OpenDBTracer(target)
	if err != nil {
		return fmt.Errorf("db eBPF: %w", err)
	}
	c.tracer, c.attach, c.onPush = t, t.AttachMode(), t.Server.OnPush()
	c.agg = newDBStatementAgg(t.Server.Engine, syscallTable(runtime.GOARCH))
	if t.NoWaits != nil {
		c.agg.waitsOff = 1
	}
	c.publish() // the baseline a report subtracts
	c.wg.Add(2)
	go c.readLoop()
	go c.publishLoop()
	return nil
}

func (c *DBEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		if c.tracer == nil {
			return
		}
		c.tracer.Interrupt()
		c.wg.Wait()
		c.mu.Lock() // the budget reads and detaches from another goroutine
		defer c.mu.Unlock()
		_ = c.tracer.Close()
		c.tracer = nil
	})
}

func (c *DBEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// UprobeAttach is the path the probe's uprobes took (#218), read at Start.
func (c *DBEBPFCollector) UprobeAttach() string { return c.attach }

// CoverageGaps is what the probe is not on.
func (c *DBEBPFCollector) CoverageGaps() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tracer == nil {
		return nil
	}
	var gaps []string
	if len(c.tracer.Others) > 0 {
		gaps = append(gaps, "it is on the first server found, and not on: "+strings.Join(c.tracer.Others, "; "))
	}
	if err := c.tracer.NoWaits; err != nil {
		gaps = append(gaps, "what the statements wait on is not seen: "+err.Error())
	}
	return gaps
}

func (c *DBEBPFCollector) readLoop() {
	defer c.wg.Done()
	var rec ringbuf.Record
	var r bpf.DBRecord
	for {
		err := c.tracer.ReadRaw(&rec)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			continue
		}
		if bpf.ParseDBRecord(rec.RawSample, &r) == nil {
			c.mu.Lock()
			c.agg.add(&r)
			c.mu.Unlock()
		}
		clear(rec.RawSample) // a statement's literals stay no longer than this
	}
}

func (c *DBEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(dbInterval)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			c.publish()
		}
	}
}

func (c *DBEBPFCollector) publish() {
	counts, err := c.tracer.Counts()
	if err != nil {
		fmt.Fprintf(os.Stderr, "db: %v\n", err)
		return
	}
	c.mu.Lock()
	out := c.agg.snapshot(c.listCap)
	c.mu.Unlock()
	out.Timestamp = time.Now()
	out.Engine, out.Version, out.Children = c.tracer.Server.Engine, c.tracer.Server.Version, c.tracer.Children
	out.NotRun, out.Unfinished, out.RingLost, out.ThreadsFull = counts.NotRun, counts.Unfinished, counts.RingLost, counts.ThreadsFull
	out.SkippedRuns = c.tracer.Skipped()
	publish(c.ch, out)
}

// ─── The budget ─────────────────────────────────────────────────────────────

// ProbeCost is what the uprobes and the switches cost the target so far.
func (c *DBEBPFCollector) ProbeCost() (bpf.ProbeCostCounters, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tracer == nil {
		return bpf.ProbeCostCounters{}, errors.New("stopped")
	}
	u, s, err := c.tracer.Costs()
	return bpf.ProbeCostCounters{Entries: u.Entries, Returns: u.Returns + s.Returns, Timed: u.Timed + s.Timed, TimedNs: u.TimedNs + s.TimedNs}, err
}

func (c *DBEBPFCollector) cheapTrap() bool { return c.onPush }

// ShedWaits takes the probe off the switches, which are what it can do without: the
// statements and their times remain. false: it already had.
func (c *DBEBPFCollector) ShedWaits() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tracer == nil || c.agg.waitsOff != 0 {
		return false
	}
	c.agg.waitsOff = monotonicNs() // before it is off: no statement is said to have waited less than it did
	c.tracer.DetachWaits()
	return true
}

// TargetCPU is the CPU time of what the statements run in, from which the budget is a share.
func (c *DBEBPFCollector) TargetCPU() (time.Duration, bool) {
	switch {
	case c.cgroup != "":
		b, err := os.ReadFile(c.cgroup + "/cpu.stat")
		if err != nil {
			return 0, false
		}
		for l := range strings.Lines(string(b)) {
			if v, ok := strings.CutPrefix(l, "usage_usec "); ok {
				n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
				return time.Duration(n) * time.Microsecond, err == nil
			}
		}
		return 0, false
	case c.childrenRun():
		return treeCPU(c.pid)
	}
	return processCPU(c.pid)
}

func (c *DBEBPFCollector) childrenRun() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tracer != nil && c.tracer.Children
}

// treeCPU is the CPU time of a process, of its children, and of those it has waited for.
func treeCPU(pid int) (time.Duration, bool) {
	// utime, stime, cutime, cstime: fields 14 to 17, counted past the name.
	read := func(pid string) (own, waited time.Duration, ppid string, ok bool) {
		b, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			return 0, 0, "", false
		}
		f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(f) < 15 {
			return 0, 0, "", false
		}
		var n [4]int64
		for i := range n {
			n[i], _ = strconv.ParseInt(f[11+i], 10, 64)
		}
		const tick = time.Second / 100
		return time.Duration(n[0]+n[1]) * tick, time.Duration(n[2]+n[3]) * tick, f[1], true
	}
	root := strconv.Itoa(pid)
	own, waited, _, ok := read(root)
	if !ok {
		return 0, false
	}
	total := own + waited
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", pid, pid))
	if err != nil {
		return 0, false
	}
	for _, child := range strings.Fields(string(b)) {
		if own, _, ppid, ok := read(child); ok && ppid == root {
			total += own
		}
	}
	return total, true
}
