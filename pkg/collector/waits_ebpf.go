//go:build linux && ebpf

package collector

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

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
	sym       *symbol.Symbolizer
	pid       int
	listCap   int
	threshold uint64
	table     []string
	keys      *taskKeys
	mem       *os.File
	memErr    string
	clock     jiffyClock

	ch   chan interface{}
	stop chan struct{}
	done chan struct{}

	// stacks holds each thread's last walked stack, by the registers it was
	// walked from: one entry a thread, so a thread that waits somewhere new
	// replaces its entry rather than adding one.
	mu     sync.Mutex
	stacks map[uint32]waitsStack
}

// waitsStackKey is one wait: a thread's registers while it sleeps.
type waitsStackKey struct {
	pc, sp, fp, lr uint64
	nr             int32
}

type waitsStack struct {
	key    waitsStackKey
	frames []WaitFrame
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
		stacks:    map[uint32]waitsStack{},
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
	c.threads, c.tracer, c.pid = t, it, pid
	c.keys = newTaskKeys(pid)
	// The baseline a kernel tick's length is measured from, by the first
	// snapshot a second later.
	if tasks, err := it.Snapshot(); err == nil && len(tasks) > 0 {
		c.clock.observe(tasks[0].Jiffies, time.Now())
	}
	if e := it.SocketsError(); e != "" {
		fmt.Fprintf(os.Stderr, "waits: no socket list for pid %d: %s\n", pid, e)
	}
	if f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid)); err == nil {
		c.mem = f
	} else {
		c.memErr = err.Error()
		fmt.Fprintf(os.Stderr, "waits: stacks and lock owners unavailable for pid %d: %v\n", pid, err)
	}
	if sym, err := symbol.NewSymbolizer(pid, symbol.WithDebuginfod(c.syms)); err == nil {
		c.sym = sym
	} else {
		fmt.Fprintf(os.Stderr, "waits: symbolization unavailable for pid %d: %v\n", pid, err)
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
	if c.mem != nil {
		c.mem.Close()
	}
	if c.sym != nil {
		_ = c.sym.Close()
	}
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
	c.mu.Lock()
	for tid := range c.stacks {
		if !live[tid] {
			delete(c.stacks, tid)
		}
	}
	c.mu.Unlock()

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

// stack walks a sleeping thread's frame pointers through the target's memory
// and symbolizes each frame, once per wait.
func (c *WaitsEBPFCollector) stack(t bpf.WaitsTask) []WaitFrame {
	key := waitsStackKey{pc: t.PC, sp: t.SP, fp: t.FP, lr: t.LR, nr: t.Nr}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, ok := c.stacks[t.TID]; ok && s.key == key {
		return s.frames
	}
	read := func(uint64) (uint64, uint64, bool) { return 0, 0, false }
	if c.mem != nil {
		read = func(fp uint64) (uint64, uint64, bool) {
			var b [16]byte
			if n, err := c.mem.ReadAt(b[:], int64(fp)); err != nil || n != 16 {
				return 0, 0, false
			}
			return binary.NativeEndian.Uint64(b[:8]), binary.NativeEndian.Uint64(b[8:]), true
		}
	}
	addrs := unwindFrames(t.PC, t.FP, c.returnAddress(t), read, waitsStackDepth)
	frames := make([]WaitFrame, 0, len(addrs))
	for i, a := range addrs {
		f := WaitFrame{Addr: a}
		if c.sym != nil {
			s := c.sym.Symbolize(a)
			f.Func, f.File, f.Line, f.Module, f.Offset, f.BuildID = s.Func, s.File, s.Line, s.Module, s.Offset, s.BuildID
		}
		// arm64's link register holds the caller only in a function that
		// has called nothing yet; otherwise it points into the function
		// itself, which the pc already names.
		if i == 1 && t.LR != 0 && a == t.LR && f.Func != "" && f.Func == frames[0].Func && f.Module == frames[0].Module {
			continue
		}
		frames = append(frames, f)
	}
	c.stacks[t.TID] = waitsStack{key: key, frames: frames}
	return frames
}

// dwarfSP is the stack pointer's DWARF register number, by architecture.
var dwarfSP = map[string]int{"amd64": 7, "arm64": 31}[runtime.GOARCH]

// returnAddress is where the thread's innermost function returns to, which a
// frame-pointer walk cannot give when that function keeps no frame. arm64
// has it in the link register. x86 has it on the stack, where the function's
// .eh_frame says (CFAAt): glibc's __lll_lock_wait keeps no frame on x86-64,
// and without this its caller, pthread_mutex_lock, is not on the stack.
// 0 when neither says.
func (c *WaitsEBPFCollector) returnAddress(t bpf.WaitsTask) uint64 {
	if t.LR != 0 || c.sym == nil || c.mem == nil {
		return t.LR
	}
	cfa, ok := c.sym.CFAAt(t.PC)
	if !ok || !cfa.RAKnown || cfa.Reg != dwarfSP {
		return 0 // a frame-pointer-based CFA: the walk has it already
	}
	var b [8]byte
	at := int64(t.SP) + cfa.Off + cfa.RAOff
	if n, err := c.mem.ReadAt(b[:], at); err != nil || n != 8 {
		return 0
	}
	return binary.NativeEndian.Uint64(b[:])
}

// readU32 reads one word of the target's memory.
func (c *WaitsEBPFCollector) readU32(addr uint64) (uint32, bool) {
	if c.mem == nil {
		return 0, false
	}
	var b [4]byte
	if n, err := c.mem.ReadAt(b[:], int64(addr)); err != nil || n != 4 {
		return 0, false
	}
	return binary.NativeEndian.Uint32(b[:]), true
}

// fd classifies one of the target's fds by its link, and names a file's
// device.
func (c *WaitsEBPFCollector) fd(fd int) (uint32, string) {
	p := fmt.Sprintf("/proc/%d/fd/%d", c.pid, fd)
	link, err := os.Readlink(p)
	if err != nil {
		return 0, ""
	}
	var st syscall.Stat_t
	mode := uint32(0)
	statted := !strings.Contains(link, ":") && syscall.Stat(p, &st) == nil
	if statted {
		mode = st.Mode
	}
	cls := fdClassOfLink(link, mode)
	dev := ""
	if statted && cls == bpf.FdClassFile {
		dev = fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	}
	return cls, dev
}
