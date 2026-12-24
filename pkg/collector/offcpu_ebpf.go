//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// OffCPUEBPFCollector publishes where the target's threads spent their time
// asleep, by reason and call site, every second (#228). It holds the Set's
// threads tracer, which it shares with the threads collector: the kernel side
// is the threads program's switch path plus the classifier it tail-calls.
//
// Threads asleep since before the attach never went to sleep where the
// kernel could see it, and have no entry in tid_state. Their /proc state
// says they have been asleep the whole time (the threads collector's unseen
// rule, #150), and /proc/<pid>/task/<tid>/syscall says on what, so their time
// goes to its reason, without a histogram or a site.
type OffCPUEBPFCollector struct {
	share   *threadsShare
	tracer  *bpf.ThreadsTracer
	syms    *symbol.Debuginfod
	sym     *symbol.Symbolizer
	pid     int
	listCap int
	table   []string
	keys    *taskKeys

	ch   chan interface{}
	stop chan struct{}
	done chan struct{}

	// readMu orders the readings: the loop's, and the lifecycle collector's
	// at a SIGTERM and at the exit (#241). released is set under it once the
	// tracer is let go.
	readMu   sync.Mutex
	released bool

	// Under readMu too (#221): the waits' stacks, what their copies say of
	// each row, and the copied waits that have not been charged yet.
	stacks *copiedStacks
	shares *stackShares
	waits  map[uint64]copiedWait

	mu          sync.Mutex
	siteCache   map[int32]lockSite
	stackCache  map[int32][]symbol.Frame
	sinceAttach [offCPUReasons]uint64
	lastAt      uint64 // CLOCK_MONOTONIC of the last reading, or of the start
}

// copiedWait is a wait whose stack was copied, until the kernel charges it.
type copiedWait struct {
	row    shareRow // its class and frame-pointer stack: the row that counts it
	stack  int32    // the stack its copy showed
	weight float64
}

// copiedWaitCap bounds the waits held. There is one per sleeping thread, and
// the threads that died asleep, whose wait is never charged.
const copiedWaitCap = 65536

// NewOffCPUEBPFCollector builds one on its own tracer.
func NewOffCPUEBPFCollector(syms *symbol.Debuginfod) *OffCPUEBPFCollector {
	return newOffCPUEBPFCollector(newThreadsShare(bpf.ThreadsOptions{OffCPU: true}), syms)
}

func newOffCPUEBPFCollector(share *threadsShare, syms *symbol.Debuginfod) *OffCPUEBPFCollector {
	return &OffCPUEBPFCollector{
		share:      share,
		syms:       syms,
		listCap:    DefaultListCap,
		table:      syscallTable(runtime.GOARCH),
		ch:         make(chan interface{}, 4),
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
		siteCache:  map[int32]lockSite{},
		stackCache: map[int32][]symbol.Frame{},
		shares:     newStackShares(),
		waits:      map[uint64]copiedWait{},
	}
}

// SetListCap sets how many sites a reading carries. 0 keeps the default.
// Call it before Start.
func (c *OffCPUEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

func (c *OffCPUEBPFCollector) Start(pid int) error {
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/task", pid)); err != nil {
		return fmt.Errorf("process %d not found: %w", pid, err)
	}
	t, err := c.share.acquire(pid)
	if err != nil {
		return fmt.Errorf("offcpu eBPF: %w", err)
	}
	if err := t.OffCPUErr(); err != nil {
		c.share.release()
		return fmt.Errorf("offcpu eBPF: %w", err)
	}
	if !t.OffCPUActive() {
		c.share.release()
		return errors.New("offcpu eBPF: the threads tracer was opened without the classifier")
	}
	at, err := bpf.MonotonicNanos()
	if err != nil {
		c.share.release()
		return fmt.Errorf("offcpu: %w", err)
	}
	c.tracer, c.pid, c.lastAt = t, pid, at
	c.keys = newTaskKeys(pid)
	if sym, err := symbol.NewSymbolizer(pid, symbol.WithDebuginfod(c.syms)); err == nil {
		c.sym = sym
	} else {
		fmt.Fprintf(os.Stderr, "offcpu: call-site symbolization unavailable for pid %d: %v\n", pid, err)
	}
	c.stacks = newCopiedStacks(t.OffCPUCopies(), c.sym, t.ResolveOffCPUStack)
	go c.loop()
	return nil
}

func (c *OffCPUEBPFCollector) Stop() {
	select {
	case <-c.stop:
		return
	default:
	}
	close(c.stop)
	if c.tracer == nil {
		return
	}
	<-c.done
	c.readMu.Lock()
	c.released = true
	c.share.release()
	c.readMu.Unlock()
	c.mu.Lock()
	if c.sym != nil {
		_ = c.sym.Close()
		c.sym = nil
	}
	c.mu.Unlock()
}

func (c *OffCPUEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

func (c *OffCPUEBPFCollector) loop() {
	defer close(c.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	poll := time.NewTicker(stackCopyPoll)
	defer poll.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-poll.C:
			c.readMu.Lock()
			c.drainCopies()
			c.readMu.Unlock()
		case <-tick.C:
			c.readMu.Lock()
			v, err := c.read()
			c.readMu.Unlock()
			if err == nil {
				publish(c.ch, v)
			}
		}
	}
}

// drainCopies unwinds the stacks the classifier copied since the last call
// (#221). Each waits here for its wait to end.
func (c *OffCPUEBPFCollector) drainCopies() {
	c.stacks.drain(func(cp *bpf.StackCopy, stack int32) bool {
		if len(c.waits) >= copiedWaitCap {
			clear(c.waits)
		}
		c.waits[cp.ID] = copiedWait{
			row:   shareRow{scope: cp.Aux, stack: cp.FPStack},
			stack: stack, weight: cp.Weight,
		}
		return true
	})
}

// chargeCopies credits the copied waits that ended to the stacks they showed.
func (c *OffCPUEBPFCollector) chargeCopies(r bpf.OffCPUReading) {
	ids := make([]uint64, 0, len(r.Copies))
	for id, ns := range r.Copies {
		ids = append(ids, id)
		w, ok := c.waits[id]
		if !ok {
			continue
		}
		delete(c.waits, id)
		c.shares.add(offCPURow(w.row, r), w.stack, 1, w.weight, [shareMetrics]float64{1, float64(ns)})
	}
	c.tracer.ForgetOffCPUCopies(ids)
}

// read takes one reading: the kernel's maps, then /proc for the threads the
// kernel has never seen go to sleep. The reading is stamped when the maps were
// read, which is the moment its counts run to. The fold symbolizes, slowest
// on the first reading, and stamped after it the span between two readings
// read 0.19 to 0.25s short of the 3s they covered (the selftest, on a host
// under memory pressure).
func (c *OffCPUEBPFCollector) read() (OffCPU, error) {
	r, err := c.tracer.OffCPU()
	if err != nil {
		return OffCPU{}, err
	}
	at := time.Now()
	// Every wait in the reading was copied before it, so its copy is in the
	// ring by now.
	c.drainCopies()
	c.chargeCopies(r)
	taskDir := fmt.Sprintf("/proc/%d/task", c.pid)
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return OffCPU{}, err
	}
	threads := 0
	alive := make(map[uint32]bool, len(entries))
	liveKeys := make([]int, 0, len(entries))
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		threads++
		alive[uint32(tid)] = true
		key, ok := c.keys.key(taskDir, e.Name(), uint32(tid))
		if ok {
			liveKeys = append(liveKeys, int(key))
		}
		if !ok || r.Known[key] {
			continue
		}
		if reason, ok := c.procReason(filepath.Join(taskDir, e.Name())); ok && r.At > c.lastAt {
			c.sinceAttach[reason] += r.At - c.lastAt
		}
	}
	c.keys.forget(alive)
	// The threads collector prunes too; with threads off this one has to, or
	// the threads that exited fill tid_state.
	_ = c.tracer.PruneDeadTIDs(liveKeys)
	if r.At > c.lastAt {
		c.lastAt = r.At
	}

	v := foldOffCPU(r, offCPUFold{
		table: c.table,
		site:  c.site,
		split: func(k bpf.OffCPUSiteKey, s bpf.OffCPUSiteStat) []sharePart {
			return c.shares.split(shareRow{scope: uint64(k.Class), stack: k.Stack},
				[shareMetrics]uint64{s.Count, s.SumNs})
		},
		opened: func(copy uint64) (int32, bool) {
			w, ok := c.waits[copy]
			return w.stack, ok
		},
		end: func(stack int32) symbol.StackEnd {
			_, end := c.stacks.stack(stack)
			return end
		},
		listCap:     c.listCap,
		sinceAttach: c.sinceAttach,
		threads:     threads,
	})
	v.Timestamp = at
	return v, nil
}

// graceMark is the reading at the target's first SIGTERM (#241): the waits so
// far by reason, with the open ones up to now, and the threads asleep since
// before the attach, which the kernel will not charge.
func (c *OffCPUEBPFCollector) graceMark(termNs uint64) (*graceMark, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.released || c.tracer == nil {
		return nil, errors.New("offcpu: not running")
	}
	r, err := c.tracer.OffCPU()
	if err != nil {
		return nil, err
	}
	taskDir := fmt.Sprintf("/proc/%d/task", c.pid)
	entries, err := os.ReadDir(taskDir)
	if err != nil {
		return nil, err
	}
	m := &graceMark{termNs: termNs, at: r.At, base: graceTotals(r, c.table, true)}
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		m.threads++
		key, ok := c.keys.key(taskDir, e.Name(), uint32(tid))
		if !ok || r.Known[key] {
			continue
		}
		if reason, ok := c.procReason(filepath.Join(taskDir, e.Name())); ok {
			m.unseen[reason]++
		}
	}
	return m, nil
}

// graceWaits is the window since m, read at the target's exit: by then every
// thread has gone, and the kernel has charged every wait.
func (c *OffCPUEBPFCollector) graceWaits(m *graceMark) (*GraceWaits, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.released || c.tracer == nil {
		return nil, errors.New("offcpu: not running")
	}
	r, err := c.tracer.OffCPU()
	if err != nil {
		return nil, err
	}
	return graceDiff(m, graceTotals(r, c.table, false)), nil
}

// procReason is the reason a thread the kernel has not seen go to sleep has
// been asleep for, from /proc: false when it is not asleep (running, or
// exited) or its state cannot be read.
func (c *OffCPUEBPFCollector) procReason(dir string) (OffCPUReason, bool) {
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, false
	}
	_, state, _, ok := parseThreadStat(stat)
	if !ok {
		return 0, false
	}
	switch state {
	case 'R', 'Z', 'X':
		return 0, false
	}
	line, err := os.ReadFile(filepath.Join(dir, "syscall"))
	if err != nil {
		return OffCPUUnclassified, true
	}
	nr, arg0, inSyscall, ok := parseProcSyscall(string(line))
	if !ok {
		return OffCPUUnclassified, true
	}
	name := ""
	var fdClass uint32
	if inSyscall {
		name = syscallName(uint32(nr), c.table)
		if isReadWrite(name) {
			fdClass = c.procFDClass(int(arg0))
		}
	}
	stopped := state == 'T' || state == 't'
	return offCPUReason(name, fdClass, false, state == 'D', stopped), true
}

// procFDClass classifies one of the target's fds by its link.
func (c *OffCPUEBPFCollector) procFDClass(fd int) uint32 {
	p := fmt.Sprintf("/proc/%d/fd/%d", c.pid, fd)
	link, err := os.Readlink(p)
	if err != nil {
		return 0
	}
	var st syscall.Stat_t
	mode := uint32(0)
	if !strings.Contains(link, ":") && syscall.Stat(p, &st) == nil {
		mode = st.Mode
	}
	return fdClassOfLink(link, mode)
}

// site resolves a stack id to the place that waited (pickOffCPUSite), cached:
// a stack id names one stack for the tracer's lifetime. With no symbolizer
// the site has no address, so each stack stays a site of its own.
func (c *OffCPUEBPFCollector) site(stack int32) lockSite {
	if stack < 0 {
		return lockSite{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.siteCache[stack]; ok {
		return s
	}
	if c.sym == nil {
		return lockSite{}
	}
	frames, _ := c.stacks.siteFrames(stack, c.sym.Symbolize)
	if len(frames) == 0 {
		return lockSite{}
	}
	s := pickOffCPUSite(frames, c.sym.Symbolize)
	c.siteCache[stack] = s
	return s
}

// ResolveStack returns the leaf-first frames of a stack the classifier took,
// for the ResolveStack RPC (OffCPUSite.StackID). Safe for concurrent use.
func (c *OffCPUEBPFCollector) ResolveStack(stackID uint64) ([]symbol.Frame, bool) {
	sid := int32(stackID)
	if c.tracer == nil || sid < 0 {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if fr, ok := c.stackCache[sid]; ok {
		return fr, true
	}
	if c.sym == nil {
		return nil, false
	}
	addrs, _ := c.stacks.stack(sid)
	if len(addrs) == 0 {
		return nil, false
	}
	frames := make([]symbol.Frame, 0, len(addrs))
	for _, a := range addrs {
		frames = append(frames, c.sym.Symbolize(a))
	}
	c.stackCache[sid] = frames
	return frames, true
}

// ProcessBuildID is the target executable's build-id.
func (c *OffCPUEBPFCollector) ProcessBuildID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sym == nil {
		return ""
	}
	return c.sym.ProcessBuildID()
}
