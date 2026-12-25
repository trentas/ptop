//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// TLSVerifyEBPFCollector publishes TLSVerification every second (#215). Its
// programs write to the tlsmeta collector's ring, whose reader counts for both:
// it has to be started first, and stopped last.
type TLSVerifyEBPFCollector struct {
	meta   *TLSMetaEBPFCollector
	tracer *bpf.TLSVerifyTracer
	attach string
	gaps   []string
	syms   *symbol.Debuginfod
	ch     chan interface{}
	stop   chan struct{}
	wg     sync.WaitGroup
	once   sync.Once

	// Under meta.mu.
	agg    *tlsVerifyAgg
	sym    *symbol.Symbolizer // nil if the target's mappings could not be read
	stacks *copiedStacks
	copied map[uint64]int32 // the copies read ahead of their record
	sites  map[int32]TLSVerifySite
}

const (
	tlsVerifyInterval = time.Second
	// tlsVerifyFrames is how much of a site's stack is told.
	tlsVerifyFrames = 32
)

// NewTLSVerifyEBPFCollector is a collector beside meta. syms is the optional
// off-ELF symbol source.
func NewTLSVerifyEBPFCollector(meta *TLSMetaEBPFCollector, syms *symbol.Debuginfod) *TLSVerifyEBPFCollector {
	return &TLSVerifyEBPFCollector{meta: meta, syms: syms, ch: make(chan interface{}, 8), stop: make(chan struct{}),
		copied: map[uint64]int32{}, sites: map[int32]TLSVerifySite{}}
}

// Start returns an error wrapping bpf.ErrNoTLSVerify for a target with no TLS
// library it knows.
func (c *TLSVerifyEBPFCollector) Start(pid int) error {
	if c.meta == nil || c.meta.tracer == nil {
		return errors.New("tlsverify eBPF: the tlsmeta probe does not run")
	}
	// Before the attach: the first record finds who counts it.
	c.meta.mu.Lock()
	c.agg = newTLSVerifyAgg(c.stackOf)
	c.meta.mu.Unlock()
	t, err := bpf.OpenTLSVerifyTracer(pid, c.meta.tracer)
	if err != nil {
		return fmt.Errorf("tlsverify eBPF: %w", err)
	}
	c.attach, c.gaps = t.AttachMode(), t.CoverageGaps()
	sym, err := symbol.NewSymbolizer(pid, symbol.WithDebuginfod(c.syms))
	if err != nil {
		sym = nil
		fmt.Fprintf(os.Stderr, "tlsverify: call-site symbolization unavailable for pid %d: %v\n", pid, err)
	}
	c.meta.mu.Lock()
	c.tracer, c.sym = t, sym
	c.stacks = newCopiedStacks(t.Copies(), sym, func(int32) ([]uint64, error) { return nil, errors.New("no walk of the kernel's") })
	c.agg.from = monotonicNs()
	c.meta.agg.verify = c.agg
	c.meta.mu.Unlock()
	c.publish() // the baseline a report subtracts
	c.wg.Add(1)
	go c.publishLoop()
	return nil
}

func (c *TLSVerifyEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		c.wg.Wait()
		if c.tracer == nil {
			return
		}
		c.meta.mu.Lock()
		c.meta.agg.verify = nil
		c.meta.mu.Unlock()
		_ = c.tracer.Close()
	})
}

func (c *TLSVerifyEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// UprobeAttach is the path the probe's uprobes took (#218), read at Start.
func (c *TLSVerifyEBPFCollector) UprobeAttach() string { return c.attach }

// CoverageGaps is what the probe attached without.
func (c *TLSVerifyEBPFCollector) CoverageGaps() []string { return c.gaps }

func (c *TLSVerifyEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(tlsVerifyInterval)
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

func (c *TLSVerifyEBPFCollector) publish() {
	c.meta.mu.Lock()
	snap := c.agg.snapshot(c.site)
	c.meta.mu.Unlock()
	snap.Timestamp = time.Now()
	snap.OpenSSL, snap.Go = c.tracer.OpenSSL, c.tracer.Go
	publish(c.ch, snap)
}

// stackOf is the stack a copy showed, -1 for none. The copy went into its ring
// before the record that names it into its own. Under meta.mu.
func (c *TLSVerifyEBPFCollector) stackOf(id uint64) int32 {
	s, ok := c.copied[id]
	if !ok {
		if len(c.copied) >= secCopiedCap {
			clear(c.copied) // the copies of handshakes that were never told
		}
		c.stacks.drain(func(cp *bpf.StackCopy, s int32) bool {
			c.copied[cp.ID] = s
			return cp.ID != id
		})
		if s, ok = c.copied[id]; !ok {
			return -1
		}
	}
	// It stays: one SSL can make several handshakes from its first stack.
	return s
}

// site is a stack, resolved. Under meta.mu.
func (c *TLSVerifyEBPFCollector) site(id int32) TLSVerifySite {
	if s, ok := c.sites[id]; ok {
		return s
	}
	var s TLSVerifySite
	addrs, end := c.stacks.stack(id)
	s.StackEnd, s.StackDepth = end, len(addrs)
	if c.sym != nil {
		frames := make([]symbol.Frame, 0, len(addrs))
		for _, a := range addrs {
			frames = append(frames, c.sym.Symbolize(a))
		}
		s.Site, s.SiteKnown = pickTLSSite(frames)
		s.Stack = frames[:min(len(frames), tlsVerifyFrames)]
	}
	c.sites[id] = s
	return s
}
