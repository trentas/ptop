//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// SecurityEBPFCollector consumes the eBPF security ring buffer (#59) and
// publishes one SecurityEvent per runtime PROT_EXEC mapping (mmap/mprotect) or
// SELinux AVC denial observed for the target. For exec-map events it resolves
// the originating application call site inline (events are low-rate, so no lazy
// ResolveStack RPC is needed). eBPF-only — no /proc fallback, never simulated.
type SecurityEBPFCollector struct {
	tracer *bpf.SecurityTracer
	sym    *symbol.Symbolizer // nil if /proc maps couldn't be parsed
	syms   *symbol.Debuginfod // optional off-ELF symbol source (#119); nil = local ELF only
	ch     chan interface{}
	stop   chan struct{}

	// gaps are the tracer's, taken at start: Stop clears the tracer.
	gaps []string

	// onFileExec, if set, is told of each mmap that maps a file executable.
	onFileExec func(at time.Time, addr uint64)

	mu        sync.Mutex
	siteCache map[int32]secSite // stack_id → resolved app call site

	// readLoop's: the mappings' stacks, and the copies read ahead of their
	// event (#221).
	stacks *copiedStacks
	copied map[uint64]int32
}

// secCopiedCap bounds the copies held for an event still to come.
const secCopiedCap = 4096

// secSite is the resolved application call site for a stack_id: the raw frame
// address plus its symbolization. Cached (stacks are stable per process life).
type secSite struct {
	addr  uint64
	frame symbol.Frame
}

// NewSecurityEBPFCollector builds the collector. syms is the optional off-ELF
// symbol source (#119); nil resolves from the mapped image alone.
func NewSecurityEBPFCollector(syms *symbol.Debuginfod) *SecurityEBPFCollector {
	return &SecurityEBPFCollector{
		syms:      syms,
		ch:        make(chan interface{}, 64),
		stop:      make(chan struct{}),
		siteCache: make(map[int32]secSite),
		copied:    make(map[uint64]int32),
	}
}

// OnFileExec has fn called with each mmap that maps a file executable, stamped
// as its event is. Set it before Start.
func (c *SecurityEBPFCollector) OnFileExec(fn func(at time.Time, addr uint64)) { c.onFileExec = fn }

func (c *SecurityEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid), pid) }

// StartCgroup watches a whole cgroup subtree instead of one pid (#94).
// Implements CgroupTargeter. Call sites stay in hex: symbolization reads one
// process's memory map, and a subtree has no single process to read.
func (c *SecurityEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec), 0)
}

func (c *SecurityEBPFCollector) start(t bpf.Target, pid int) error {
	tracer, err := bpf.OpenSecurityTracer(t)
	if err != nil {
		return fmt.Errorf("security eBPF: %w", err)
	}
	c.tracer = tracer
	c.gaps = tracer.Gaps
	// Symbolize call sites best-effort: without /proc maps the sites degrade to
	// hex — never fail Start over it (same as the heap collector). With no pid
	// (cgroup mode) there is nothing to symbolize against, so skip it quietly.
	if pid <= 0 {
		c.sym = nil
	} else if sym, err := symbol.NewSymbolizer(pid, symbol.WithDebuginfod(c.syms)); err == nil {
		c.sym = sym
	} else {
		fmt.Fprintf(os.Stderr, "security: call-site symbolization unavailable for pid %d: %v\n", pid, err)
	}
	c.stacks = newCopiedStacks(tracer.Copies(), c.sym, tracer.ResolveStack)
	go c.readLoop(tracer)
	return nil
}

func (c *SecurityEBPFCollector) Stop() {
	close(c.stop)
	if c.tracer != nil {
		_ = c.tracer.Close()
		c.tracer = nil
	}
}

func (c *SecurityEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// CoverageGaps names what the probe does not see on this kernel (#210): the
// SELinux event, when the kernel has it and its layout is refused.
func (c *SecurityEBPFCollector) CoverageGaps() []string { return c.gaps }

// readLoop drains the security ring buffer, decoding each record and (for
// exec-map) resolving its call site, then publishing non-blocking. Exits on
// io.EOF (tracer closed); a garbled record is skipped, keeping the stream alive.
func (c *SecurityEBPFCollector) readLoop(tracer *bpf.SecurityTracer) {
	if tracer == nil {
		return
	}
	for {
		rec, err := tracer.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			continue
		}
		ev := c.decode(time.Now(), rec)
		if c.onFileExec != nil && ev.Kind == "exec-map" && ev.Op == "mmap" && !ev.Anon {
			c.onFileExec(ev.Timestamp, ev.Addr)
		}
		publish(c.ch, ev)
	}
}

// decode turns a raw record into a SecurityEvent, resolving the exec-map call
// site inline.
func (c *SecurityEBPFCollector) decode(ts time.Time, rec bpf.SecurityRecord) SecurityEvent {
	if rec.Kind == secKindLSM {
		return decodeSecurityLSM(ts, rec.LsmRequested, rec.LsmDenied, rec.LsmAudited)
	}
	ev := decodeSecurityExecMap(ts, rec.Op, rec.Prot, rec.Flags, rec.Addr, rec.Len)
	stack := rec.StackID
	if rec.Copy != 0 {
		if full, ok := c.copyStack(rec.Copy); ok {
			stack = full
		}
	}
	addr, frame := c.resolveSite(stack)
	_, ev.StackEnd = c.stacks.stack(stack)
	ev.CallSite = addr
	ev.AddrHex = securityAddrHex(addr)
	ev.Func = frame.Func
	ev.File = frame.File
	ev.Line = frame.Line
	ev.Module = frame.Module
	ev.Offset = frame.Offset
	return ev
}

// copyStack is the stack a mapping's copy showed (#221). The copy went into its
// ring before the event into its own, so it is there; the copies read on the
// way are other CPUs', whose events are still to come.
func (c *SecurityEBPFCollector) copyStack(id uint64) (int32, bool) {
	stack, ok := c.copied[id]
	if !ok {
		if len(c.copied) >= secCopiedCap {
			clear(c.copied) // the copies of events the ring dropped
		}
		c.stacks.drain(func(cp *bpf.StackCopy, s int32) bool {
			c.copied[cp.ID] = s
			return cp.ID != id
		})
		stack, ok = c.copied[id]
	}
	delete(c.copied, id)
	return stack, ok
}

// resolveSite maps a stack_id to the application call site that triggered the
// mapping — the first frame outside libc/ld (the leaf is the libc mmap wrapper).
// Cached under c.mu. Returns (0, zero) when the stack walk failed.
func (c *SecurityEBPFCollector) resolveSite(stackID int32) (uint64, symbol.Frame) {
	if stackID < 0 || c.tracer == nil {
		return 0, symbol.Frame{}
	}
	c.mu.Lock()
	if s, ok := c.siteCache[stackID]; ok {
		c.mu.Unlock()
		return s.addr, s.frame
	}
	c.mu.Unlock()

	frames, _ := c.stacks.stack(stackID)
	if len(frames) == 0 {
		return 0, symbol.Frame{}
	}

	var site secSite
	if c.sym != nil {
		for _, f := range frames {
			if f == 0 {
				continue
			}
			fr := c.sym.Symbolize(f)
			if !isLoaderModule(fr.Module) {
				site = secSite{addr: f, frame: fr}
				break
			}
		}
		if site.addr == 0 { // every frame was loader/libc — fall back to the leaf
			site = secSite{addr: frames[0], frame: c.sym.Symbolize(frames[0])}
		}
	} else {
		site = secSite{addr: frames[0]}
	}

	c.mu.Lock()
	c.siteCache[stackID] = site
	c.mu.Unlock()
	return site.addr, site.frame
}
