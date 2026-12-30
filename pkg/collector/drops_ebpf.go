//go:build linux && ebpf

package collector

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// DropsEBPFCollector publishes PacketDrops every second (#232).
type DropsEBPFCollector struct {
	pid      int // 0: a cgroup or a tree
	tracer   *bpf.DropsTracer
	resolver *SocketResolver
	caveat   string
	listCap  int
	ch       chan interface{}
	stop     chan struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

const (
	dropsInterval = time.Second
	// The target's sockets are read again for those it was handed, and its addresses for
	// those its network namespace was given: for at most 1% of the time, as 20,000 sockets
	// take 0.3s.
	dropsReseed    = 5 * time.Second
	dropsReseedCut = 100
	dropsAddresses = time.Minute
)

func NewDropsEBPFCollector() *DropsEBPFCollector {
	return &DropsEBPFCollector{resolver: NewSocketResolver(), listCap: dropsListCap, ch: make(chan interface{}, 8), stop: make(chan struct{})}
}

// SetListCap raises the other ends listed of each reason (0: the default).
func (c *DropsEBPFCollector) SetListCap(n int) {
	if n > 0 {
		c.listCap = n
	}
}

func (c *DropsEBPFCollector) Start(pid int) error {
	c.pid = pid
	c.resolver.ForPID(pid)
	return c.start(bpf.TargetPID(pid))
}

func (c *DropsEBPFCollector) StartCgroup(spec string) error {
	c.caveat = "cgroup scope: sockets opened before the capture are not known to be the target's (that needs a pid): " +
		"a packet of one is unattributed, or in no count"
	return c.start(bpf.TargetCgroup(spec))
}

func (c *DropsEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

// start returns an error wrapping bpf.ErrNoDropReason on a kernel that gives no reason.
func (c *DropsEBPFCollector) start(target bpf.Target) error {
	t, err := bpf.OpenDropsTracer(target)
	if err != nil {
		return fmt.Errorf("drops eBPF: %w", err)
	}
	c.tracer = t
	if err := c.seed(true); err != nil {
		c.caveat = fmt.Sprintf("the target's sockets of before the capture were not all read (%v): "+
			"a packet of one can be unattributed, or in no count", err)
	}
	c.publish() // the baseline a report subtracts
	c.wg.Add(1)
	go c.publishLoop()
	return nil
}

func (c *DropsEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		c.wg.Wait()
		_ = c.tracer.Close()
	})
}

func (c *DropsEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// CoverageGaps is what the probe attached without.
func (c *DropsEBPFCollector) CoverageGaps() []string { return c.tracer.CoverageGaps() }

// Caveat is what the target had before the probe that it does not know of.
func (c *DropsEBPFCollector) Caveat() string { return c.caveat }

// seed tells the program of the sockets the target has, from /proc.
func (c *DropsEBPFCollector) seed(addresses bool) error {
	if c.pid <= 0 {
		return nil
	}
	netns, err := netnsInode(c.pid)
	if err != nil {
		return err
	}
	sockets, _, _, err := targetSockets(c.pid, c.resolver)
	if err != nil {
		return err
	}
	conns, ports := dropsSeed(sockets)
	if !addresses {
		return c.tracer.Seed(netns, conns, ports, nil)
	}
	addrs, err := readLocalAddresses(c.pid)
	if e := c.tracer.Seed(netns, conns, ports, addrs); e != nil {
		return e
	}
	return err
}

func (c *DropsEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(dropsInterval)
	defer tick.Stop()
	next, addresses := time.Now().Add(dropsReseed), time.Now().Add(dropsAddresses)
	for {
		select {
		case <-c.stop:
			return
		case <-tick.C:
			if now := time.Now(); !now.Before(next) {
				too := !now.Before(addresses)
				_ = c.seed(too)
				if too {
					addresses = now.Add(dropsAddresses)
				}
				next = now.Add(max(dropsReseed, dropsReseedCut*time.Since(now)))
			}
			c.publish()
		}
	}
}

func (c *DropsEBPFCollector) publish() {
	drops, counts, err := c.tracer.Drops()
	if err != nil {
		fmt.Fprintf(os.Stderr, "drops: %v\n", err)
		return // a part of them would read as all
	}
	out := packetDrops(drops, counts, c.listCap)
	out.Timestamp = time.Now()
	publish(c.ch, out)
}
