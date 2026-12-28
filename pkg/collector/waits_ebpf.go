//go:build linux && ebpf

package collector

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// waitsStackDepth is how many frames a blocked thread's stack keeps.
const waitsStackDepth = 32

// WaitsEBPFCollector publishes the target's blocked threads, what each waits
// for and who holds it, every second (#244).
//
// Three sources:
//   - the waits task iterator: every thread's state, syscall and registers,
//     whenever it went to sleep;
//   - the Set's threads tracer, shared: when each wait began, exact for the
//     waits that began after it attached;
//   - the target's memory, /proc/<pid>/mem: each stack, walked by its frame
//     pointers, and the futex words. The kernel's ptrace-attach check decides
//     whether ptop may read it; when it may not, the snapshot says so and
//     carries no stack beyond the pc and no owner;
//   - the waits socket iterator: the target's TCP sockets and the stamps the
//     kernel keeps on each, where the kernel links an iterator to one
//     process (6.1+).
//
// A stack is walked once per wait: it is cached by the registers, which do
// not change while the thread sleeps.
type WaitsEBPFCollector struct {
	share     *threadsShare
	threads   *bpf.ThreadsTracer
	tracer    *bpf.WaitsTracer
	syms      *symbol.Debuginfod
	listCap   int
	threshold uint64
	table     []string
	keys      *taskKeys
	clock     jiffyClock
	waitsMemory

	ch   chan interface{}
	stop chan struct{}
	done chan struct{}
}

func newWaitsEBPFCollector(share *threadsShare, syms *symbol.Debuginfod) *WaitsEBPFCollector {
	return &WaitsEBPFCollector{
		share:     share,
		syms:      syms,
		listCap:   DefaultListCap,
		threshold: uint64(WaitsDefaultThreshold),
		table:     syscallTable(runtime.GOARCH),
		ch:        make(chan interface{}, 4),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}
}

// NewWaitsEBPFCollector builds one on its own threads tracer.
func NewWaitsEBPFCollector(syms *symbol.Debuginfod) *WaitsEBPFCollector {
	return newWaitsEBPFCollector(newThreadsShare(bpf.ThreadsOptions{}), syms)
}

// SetListCap sets how many blocked threads and locks a snapshot lists. 0
// keeps the default. Call it before Start.
func (c *WaitsEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

// SetThreshold sets how long a thread must have been asleep to count as
// blocked. 0 keeps the default. Call it before Start.
func (c *WaitsEBPFCollector) SetThreshold(d time.Duration) {
	if d > 0 {
		c.threshold = uint64(d)
	}
}

func (c *WaitsEBPFCollector) Start(pid int) error {
	if _, err := os.Stat(fmt.Sprintf("/proc/%d/task", pid)); err != nil {
		return fmt.Errorf("process %d not found: %w", pid, err)
	}
	t, err := c.share.acquire(pid)
	if err != nil {
		return fmt.Errorf("waits eBPF: %w", err)
	}
	it, err := bpf.OpenWaitsTracer(pid)
	if err != nil {
		c.share.release()
		return fmt.Errorf("waits eBPF: %w", err)
	}
	c.threads, c.tracer = t, it
	c.keys = newTaskKeys(pid)
	// The baseline a kernel tick's length is measured from, by the first
	// snapshot a second later.
	if tasks, err := it.Snapshot(); err == nil && len(tasks) > 0 {
		c.clock.observe(tasks[0].Jiffies, time.Now())
	}
	if e := it.SocketsError(); e != "" {
		fmt.Fprintf(os.Stderr, "waits: no socket list for pid %d: %s\n", pid, e)
	}
	c.open(pid, symbol.WithDebuginfod(c.syms))
	if c.memErr != "" {
		fmt.Fprintf(os.Stderr, "waits: stacks and lock owners unavailable for pid %d: %s\n", pid, c.memErr)
	}
	if c.symErr != nil {
		fmt.Fprintf(os.Stderr, "waits: symbolization unavailable for pid %d: %v\n", pid, c.symErr)
	}
	go c.loop()
	return nil
}

func (c *WaitsEBPFCollector) Stop() {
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
	c.tracer.Close()
	c.share.release()
	c.close()
}

func (c *WaitsEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// Caveat says what a snapshot cannot read, or what it costs more than it
// should: the target's memory refused (no stacks past the registers, no lock
// owner), and an iterator that walks every task on the host.
func (c *WaitsEBPFCollector) Caveat() string {
	var notes []string
	if c.memErr != "" {
		notes = append(notes, "no stacks or lock owners: the target's memory is unreadable ("+c.memErr+"); CAP_SYS_PTRACE reads it")
	}
	if n := c.tracer.Caveat(); n != "" {
		notes = append(notes, n)
	}
	if n := c.tracer.SocketsError(); n != "" {
		notes = append(notes, "no socket list: "+n)
	}
	return strings.Join(notes, "; ")
}

func (c *WaitsEBPFCollector) loop() {
	defer close(c.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			if v, err := c.read(); err == nil {
				publish(c.ch, v)
			}
		}
	}
}

// read takes one snapshot. tid_state is read before the iterator: a thread
// that goes to sleep in between reads as just asleep, and one that wakes in
// between is running by the iterator, which wins.
func (c *WaitsEBPFCollector) read() (Waits, error) {
	asleep, err := c.threads.AsleepSince()
	if err != nil {
		return Waits{}, err
	}
	tasks, err := c.tracer.Snapshot()
	if err != nil {
		return Waits{}, err
	}
	var jiffyNs float64
	if len(tasks) > 0 {
		jiffyNs = c.clock.observe(tasks[0].Jiffies, time.Now())
	}
	var sockets *waitSockets
	socketsErr := c.tracer.SocketsError()
	if socketsErr == "" {
		if socks, err := c.tracer.Sockets(); err == nil {
			sockets = indexWaitSockets(socks)
		} else {
			socketsErr = err.Error()
		}
	}
	outer := c.outerTIDs()
	live := make(map[uint32]bool, len(tasks))
	for _, t := range tasks {
		live[t.TID] = true
	}
	c.keep(live)

	w := buildWaits(tasks, waitsEnv{
		threshold: c.threshold,
		listCap:   c.listCap,
		table:     c.table,
		asleep:    asleep,
		outer: func(inner uint32) int {
			if o, ok := outer[inner]; ok {
				return o
			}
			return int(inner)
		},
		stack:       c.stack,
		readU32:     c.readU32,
		fd:          c.fd,
		memReadable: c.mem != nil,
		memErr:      c.memErr,
		sockets:     sockets,
		socketsErr:  socketsErr,
		jiffyNs:     jiffyNs,
	})
	w.Timestamp = time.Now()
	return w, nil
}

// outerTIDs maps the target's own tids to ptop's, which /proc/<pid>/task
// lists. They are the same unless the target lives in a nested pid namespace.
func (c *WaitsEBPFCollector) outerTIDs() map[uint32]int {
	if !c.keys.nested {
		return nil
	}
	dir := fmt.Sprintf("/proc/%d/task", c.pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make(map[uint32]int, len(entries))
	alive := make(map[uint32]bool, len(entries))
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		alive[uint32(tid)] = true
		if inner, ok := c.keys.key(dir, e.Name(), uint32(tid)); ok {
			out[inner] = tid
		}
	}
	c.keys.forget(alive)
	return out
}
