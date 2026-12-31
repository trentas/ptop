//go:build linux && ebpf

package collector

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// startupPoll is how often the collector looks whether the window has ended.
const startupPoll = 100 * time.Millisecond

// StartupEBPFCollector publishes one Startup, when a command's start is over
// (#243), and detaches its programs then: a command that runs for an hour pays
// for its first minutes.
type StartupEBPFCollector struct {
	tracer  *bpf.StartupTracer
	limit   time.Duration
	listCap int
	out     chan interface{}
	stop    chan struct{}
	stopped sync.Once
	wg      sync.WaitGroup
}

// NewStartupEBPFCollector follows a start for limit at most.
func NewStartupEBPFCollector(limit time.Duration) *StartupEBPFCollector {
	return &StartupEBPFCollector{limit: limit, listCap: DefaultListCap, out: make(chan interface{}, 1), stop: make(chan struct{})}
}

// SetListCap sets how many dependencies the document lists; 0 keeps the default.
func (c *StartupEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

func (*StartupEBPFCollector) Start(int) error { return errors.New(startupNeedsCommand) }

func (c *StartupEBPFCollector) StartCgroup(cgroup string) error {
	return c.start(bpf.TargetCgroup(cgroup))
}

func (c *StartupEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

func (c *StartupEBPFCollector) start(t bpf.Target) error {
	tracer, err := bpf.OpenStartupTracer(t, c.limit)
	if err != nil {
		return err
	}
	c.tracer = tracer
	// The command is ptop's child, and has its mounts.
	if err := tracer.SetPathClasses(PathClassesOf(os.Getpid())); err != nil {
		fmt.Fprintf(os.Stderr, "[ptop] startup: %v\n", err)
	}
	c.wg.Add(1)
	go c.loop()
	return nil
}

func (c *StartupEBPFCollector) loop() {
	defer c.wg.Done()
	defer c.tracer.Close()
	tick := time.NewTicker(startupPoll)
	defer tick.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
		}
		ended, err := c.tracer.Ended()
		if err == nil && !ended {
			continue
		}
		var r bpf.StartupReading
		if err == nil {
			r, err = c.tracer.Read()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ptop] startup: %v\n", err)
			return
		}
		publish(c.out, startupDocument(r, c.limit, syscallTable(runtime.GOARCH), c.listCap))
		return
	}
}

func (c *StartupEBPFCollector) Stop() {
	c.stopped.Do(func() { close(c.stop) })
	c.wg.Wait()
}

func (c *StartupEBPFCollector) Subscribe() <-chan interface{} { return c.out }
