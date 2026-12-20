//go:build linux

package collector

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MemCollector reads /proc/<pid>/{statm,status,stat} every second: RSS, the
// anonymous part of it, the data segment, and the page faults with their rate.
// None of them is the heap (#205).
type MemCollector struct {
	pid  int
	ch   chan interface{}
	stop chan struct{}
	mu   sync.Mutex

	lastFaults uint64
	lastAt     time.Time
}

func NewMemCollector() *MemCollector {
	return &MemCollector{
		ch:   make(chan interface{}, 16),
		stop: make(chan struct{}),
	}
}

func (c *MemCollector) Start(pid int) error {
	c.pid = pid
	// The first read is the baseline: without one the first published fault
	// rate is a structural zero (#156).
	if _, err := c.sample(); err != nil {
		return fmt.Errorf("process %d not found: %w", pid, err)
	}
	go c.loop()
	return nil
}

func (c *MemCollector) Stop()                         { close(c.stop) }
func (c *MemCollector) Subscribe() <-chan interface{} { return c.ch }

func (c *MemCollector) loop() {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			if s, err := c.sample(); err == nil {
				publish(c.ch, s)
			}
		}
	}
}

func (c *MemCollector) sample() (MemStats, error) {
	s, err := readProcMem(c.pid)
	if err != nil {
		return MemStats{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	s.FaultsPerS = faultRate(s.PageFaults, c.lastFaults, now, c.lastAt)
	c.lastFaults, c.lastAt = s.PageFaults, now
	s.AllocsPerS = s.FaultsPerS // still sent, deprecated (#205)
	return s, nil
}

// faultRate is the page-fault rate between two readings; 0 with no earlier
// reading, which Start takes as the baseline.
func faultRate(faults, last uint64, now, lastAt time.Time) uint64 {
	if lastAt.IsZero() || faults < last {
		return 0
	}
	elapsed := now.Sub(lastAt).Seconds()
	if elapsed <= 0 {
		return 0
	}
	return uint64(float64(faults-last) / elapsed)
}

// readProcMem reads what both Linux lanes take from /proc: RSS and the data
// segment from statm, the anonymous part of RSS from status, and the page
// faults from stat. Faults come from /proc on the eBPF lane too: the kernel
// counts them per process exactly. The lane's kprobe on handle_mm_fault could
// fail to attach and read 0 as a measurement, or miss an inlined call, and it
// is gone (#210).
func readProcMem(pid int) (MemStats, error) {
	// statm: size resident shared text lib data dirty, in pages
	statm, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return MemStats{}, err
	}
	fields := strings.Fields(string(statm))
	if len(fields) < 7 {
		return MemStats{}, fmt.Errorf("malformed /proc/.../statm: %d fields", len(fields))
	}
	page := uint64(os.Getpagesize())
	resident, _ := strconv.ParseUint(fields[1], 10, 64)
	data, _ := strconv.ParseUint(fields[5], 10, 64)
	s := MemStats{RSSBytes: resident * page, DataBytes: data * page, DataKnown: true}
	s.HeapBytes = s.DataBytes // still sent, deprecated (#205)
	if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		s.AnonBytes, s.AnonKnown = statusKB(string(status), "RssAnon:")
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return MemStats{}, err
	}
	_, _, minflt, majflt, _, _ := parseProcStatTimes(stat)
	s.PageFaults = minflt + majflt
	return s, nil
}

// statusKB reads a "Key:   N kB" line of /proc/<pid>/status, in bytes.
func statusKB(status, key string) (uint64, bool) {
	for _, line := range strings.Split(status, "\n") {
		rest, ok := strings.CutPrefix(line, key)
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			return 0, false
		}
		v, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			return 0, false
		}
		return v << 10, true
	}
	return 0, false
}
