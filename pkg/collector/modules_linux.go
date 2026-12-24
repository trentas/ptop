//go:build linux

package collector

import (
	"fmt"
	"sync"
	"time"

	"github.com/trentas/ptop/pkg/symbol"
)

// How often the target's mappings are read. The security probe's exec-map calls
// ask for a reading as they happen; modulesPoll is for what no such call shows:
// a library replaced on disk or unmapped, and everything without that probe.
const (
	modulesPoll = 10 * time.Second
	// modulesGap is the least time between two readings, however many
	// libraries a program loads at once.
	modulesGap = time.Second
	// modulesSettle is how long after a call the mapping it makes is read: the
	// probe sees the call at its entry.
	modulesSettle = 50 * time.Millisecond
	// modulesRepeat is how often an unchanged inventory is published again,
	// for a consumer that missed the last one.
	modulesRepeat = time.Minute
	// modulesFirstWait bounds what a handshake waits for the first reading.
	modulesFirstWait = 3 * time.Second
)

// modulesEvery is modulesPoll, but for the selftest.
var modulesEvery = modulesPoll

// ModulesPollForSelftest makes the modules collectors started after it read
// every d, until restore.
func ModulesPollForSelftest(d time.Duration) (restore func()) {
	old := modulesEvery
	modulesEvery = d
	return func() { modulesEvery = old }
}

// ModulesCollector publishes the files the target has executable mappings of,
// with each one's build-id and package (#290). /proc only: no eBPF, and nothing
// attached to the target.
type ModulesCollector struct {
	pid  int
	ch   chan interface{}
	stop chan struct{}
	once sync.Once
	kick chan struct{}

	mu      sync.Mutex
	table   moduleTable
	sources PackageSources
	cur     LoadedModules
	have    bool
	first   chan struct{} // closed after the first reading, taken or not
	poll    time.Duration
}

func NewModulesCollector() *ModulesCollector {
	return &ModulesCollector{
		ch:    make(chan interface{}, 4),
		stop:  make(chan struct{}),
		kick:  make(chan struct{}, 1),
		first: make(chan struct{}),
		poll:  modulesEvery,
	}
}

func (c *ModulesCollector) Start(pid int) error {
	// The mappings are a ptrace-mode read: refused for another user's process
	// without CAP_SYS_PTRACE, and then no reading ever succeeds.
	if _, err := symbol.MappedFiles(pid); err != nil {
		return fmt.Errorf("the target's mappings: %w", err)
	}
	c.pid = pid
	go c.loop()
	return nil
}

func (c *ModulesCollector) Stop() { c.once.Do(func() { close(c.stop) }) }

func (c *ModulesCollector) Subscribe() <-chan interface{} { return c.ch }

// NoteFileExec tells the collector the target asked for an executable mapping of
// a file at addr. The security probe calls it.
func (c *ModulesCollector) NoteFileExec(at time.Time, addr uint64) {
	c.mu.Lock()
	c.table.noteExec(execMap{at: at, addr: addr})
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// Loaded is the inventory now. It waits for the first reading, which is under
// way since Start; ok is false when there is none.
func (c *ModulesCollector) Loaded() (m LoadedModules, ok bool) {
	t := time.NewTimer(modulesFirstWait)
	defer t.Stop()
	select {
	case <-c.first:
	case <-c.stop:
	case <-t.C:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur, c.have
}

func (c *ModulesCollector) loop() {
	c.read()
	close(c.first)
	last := time.Now()
	c.publishNow()
	published := last
	poll := time.NewTicker(c.poll)
	defer poll.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-poll.C:
		case <-c.kick:
			wait := time.NewTimer(max(modulesSettle, modulesGap-time.Since(last)))
			select {
			case <-c.stop:
				wait.Stop()
				return
			case <-wait.C:
			}
		}
		changed := c.read()
		last = time.Now()
		if changed || last.Sub(published) >= modulesRepeat {
			c.publishNow()
			published = last
		}
	}
}

func (c *ModulesCollector) publishNow() {
	c.mu.Lock()
	m, ok := c.cur, c.have
	c.mu.Unlock()
	if ok {
		publish(c.ch, m)
	}
}

// read takes one reading and reports whether the inventory changed. A target
// that is gone leaves the inventory as it was.
func (c *ModulesCollector) read() bool {
	began := time.Now()
	files, err := symbol.MappedFiles(c.pid)
	if err != nil {
		return false
	}
	c.mu.Lock()
	fresh := c.table.unseen(files)
	c.mu.Unlock()
	facts := c.learn(fresh)

	c.mu.Lock()
	defer c.mu.Unlock()
	ended := time.Now()
	changed := c.table.apply(files, began, ended, func(f symbol.MappedFile) moduleFacts { return facts[f.Exec[0]] })
	if len(files) == 0 {
		return false
	}
	c.cur, c.have = c.table.snapshot(), true
	c.cur.Timestamp, c.cur.Packages = ended, c.sources
	return changed
}

// learn reads the build-id and the package of each new file. The mappings are
// read again afterwards. A file no longer mapped where it was may have left its
// addresses to another, whose build-id would then be its own. And one replaced
// on disk meanwhile may have been given the package that replaced it.
func (c *ModulesCollector) learn(fresh []symbol.MappedFile) map[symbol.AddrRange]moduleFacts {
	if len(fresh) == 0 {
		return nil
	}
	facts := make(map[symbol.AddrRange]moduleFacts, len(fresh))
	var paths []string
	for _, f := range fresh {
		id, err := f.BuildID(c.pid)
		facts[f.Exec[0]] = moduleFacts{buildID: id, buildIDKnown: err == nil}
		if !f.Deleted {
			paths = append(paths, f.Path)
		}
	}
	pkgs, sources := packageOwners(fmt.Sprintf("/proc/%d/root", c.pid), paths)
	again, err := symbol.MappedFiles(c.pid)
	for _, f := range fresh {
		fc := facts[f.Exec[0]]
		now, ok := stillMapped(f, again)
		switch {
		case err != nil || !ok:
			fc = moduleFacts{}
		case !f.Deleted && !now.Deleted:
			fc.pkg = pkgs[f.Path]
		}
		facts[f.Exec[0]] = fc
	}
	c.mu.Lock()
	c.sources = sources
	c.mu.Unlock()
	return facts
}

func stillMapped(f symbol.MappedFile, in []symbol.MappedFile) (symbol.MappedFile, bool) {
	for _, g := range in {
		if f.SameMapping(g) {
			return g, true
		}
	}
	return symbol.MappedFile{}, false
}
