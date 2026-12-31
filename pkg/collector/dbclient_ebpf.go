//go:build linux && ebpf

package collector

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// DBClientEBPFCollector publishes DBClients every second (#230).
type DBClientEBPFCollector struct {
	peers   []DBPeer
	kinds   dbKinds
	tracer  *bpf.DBClientTracer
	listCap int
	ch      chan interface{}
	stop    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
}

const dbClientInterval = time.Second

// NewDBClientEBPFCollector also follows the servers of peers.
func NewDBClientEBPFCollector(peers []DBPeer) *DBClientEBPFCollector {
	return &DBClientEBPFCollector{peers: peers, listCap: dbClientListCap, ch: make(chan interface{}, 8), stop: make(chan struct{})}
}

// SetListCap raises the servers listed, and never lowers them: the default is
// above DefaultListCap.
func (c *DBClientEBPFCollector) SetListCap(n int) {
	c.listCap = max(n, dbClientListCap)
}

func (c *DBClientEBPFCollector) Start(pid int) error { return c.start(bpf.TargetPID(pid)) }

func (c *DBClientEBPFCollector) StartCgroup(spec string) error {
	return c.start(bpf.TargetCgroup(spec))
}

func (c *DBClientEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }

func (c *DBClientEBPFCollector) start(target bpf.Target) error {
	kinds, config, err := newDBKinds(c.peers)
	if err != nil {
		return err
	}
	c.kinds = kinds
	if c.tracer, err = bpf.OpenDBClientTracer(target, config); err != nil {
		return fmt.Errorf("dbclient eBPF: %w", err)
	}
	c.publish() // the baseline a report subtracts
	c.wg.Add(1)
	go c.publishLoop()
	return nil
}

func (c *DBClientEBPFCollector) Stop() {
	c.once.Do(func() {
		close(c.stop)
		c.wg.Wait()
		_ = c.tracer.Close()
	})
}

func (c *DBClientEBPFCollector) Subscribe() <-chan interface{} { return c.ch }

// CoverageGaps is what the probe can miss by where it is attached.
func (c *DBClientEBPFCollector) CoverageGaps() []string { return c.tracer.CoverageGaps() }

func (c *DBClientEBPFCollector) publishLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(dbClientInterval)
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

func (c *DBClientEBPFCollector) publish() {
	// The connections first: one that is made between the two has a line.
	conns, err := c.tracer.Connections()
	now := monotonicNs()
	if err == nil {
		var peers []bpf.DBPeer
		var lost bpf.DBLost
		if peers, lost, err = c.tracer.Peers(); err == nil {
			out := dbClients(peers, conns, lost, c.kinds, now, c.listCap)
			out.Timestamp = time.Now()
			publish(c.ch, out)
			return
		}
	}
	fmt.Fprintf(os.Stderr, "dbclient: %v\n", err) // a part of them would read as all
}
