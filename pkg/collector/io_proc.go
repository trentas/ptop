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

// IOThroughputCollector reads /proc/<pid>/io every 500ms and computes:
//
//   - ReadBytesPerS / WriteBytesPerS via delta of read_bytes / write_bytes
//     (storage layer — excludes cache hits, more consistent with `iotop`)
//   - ReadOps / WriteOps cumulative via syscr / syscw (syscall layer)
//   - the cumulative totals of both layers: ReadBytes / WriteBytes via
//     rchar / wchar, DiskReadBytes / DiskWriteBytes via read_bytes /
//     write_bytes. The rates below cover the storage layer only, so a total
//     of the syscall layer is the one place a cache-served read shows up.
//
// Note: read_bytes/write_bytes only records I/O that actually touches the
// device. To capture "logical" throughput including cache, use rchar/wchar
// — but the logical layer inflates when the process re-reads the same
// file multiple times (cache hit), which is not what the user wants to see
// in the throughput chart. read_bytes/write_bytes is more aligned with
// what `iotop` reports and with what will become real-deal under eBPF (#11).
type IOThroughputCollector struct {
	pid  int
	ch   chan interface{}
	stop chan struct{}
	mu   sync.Mutex

	lastReadBytes  uint64
	lastWriteBytes uint64
	lastAt         time.Time
}

func NewIOThroughputCollector() *IOThroughputCollector {
	return &IOThroughputCollector{
		ch:   make(chan interface{}, 16),
		stop: make(chan struct{}),
	}
}

func (c *IOThroughputCollector) Start(pid int) error {
	c.pid = pid
	// /proc/<pid>/io is only readable for processes of the same UID (or
	// root), so the read itself is the check: stat succeeds where the read
	// does not. The first read is also the baseline: without one the first
	// published sample is a structural zero, which reads as an idle process
	// (#156).
	if _, err := c.sample(); err != nil {
		return fmt.Errorf("could not read /proc/%d/io: %w", pid, err)
	}
	go c.loop()
	return nil
}

func (c *IOThroughputCollector) Stop()                          { close(c.stop) }
func (c *IOThroughputCollector) Subscribe() <-chan interface{}  { return c.ch }

func (c *IOThroughputCollector) loop() {
	t := time.NewTicker(500 * time.Millisecond)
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

func (c *IOThroughputCollector) sample() (IOThroughputSample, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", c.pid))
	if err != nil {
		return IOThroughputSample{}, err
	}
	io, err := parseProcIO(data)
	if err != nil {
		return IOThroughputSample{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now()
	var rps, wps float64
	if !c.lastAt.IsZero() {
		elapsed := now.Sub(c.lastAt).Seconds()
		if elapsed > 0 {
			if io.readBytes >= c.lastReadBytes {
				rps = float64(io.readBytes-c.lastReadBytes) / elapsed
			}
			if io.writeBytes >= c.lastWriteBytes {
				wps = float64(io.writeBytes-c.lastWriteBytes) / elapsed
			}
		}
	}
	c.lastReadBytes = io.readBytes
	c.lastWriteBytes = io.writeBytes
	c.lastAt = now

	return IOThroughputSample{
		ReadBytesPerS:  rps,
		WriteBytesPerS: wps,
		ReadOps:        io.syscr,
		WriteOps:       io.syscw,
		ReadBytes:      io.rchar,
		WriteBytes:     io.wchar,
		DiskReadBytes:  io.readBytes,
		DiskWriteBytes: io.writeBytes,
		SyscallCounts:  true,
		Timestamp:      now,
	}, nil
}

// procIOFields contains the /proc/<pid>/io fields we care about.
// Canonical format (1 "key: value" pair per line):
//
//	rchar: 1234
//	wchar: 5678
//	syscr: 100
//	syscw: 50
//	read_bytes: 4096
//	write_bytes: 8192
//	cancelled_write_bytes: 0
type procIOFields struct {
	rchar      uint64
	wchar      uint64
	syscr      uint64
	syscw      uint64
	readBytes  uint64
	writeBytes uint64
}

func parseProcIO(data []byte) (procIOFields, error) {
	var io procIOFields
	parsed := 0
	for _, line := range strings.Split(string(data), "\n") {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		value := strings.TrimSpace(line[colon+1:])
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "rchar":
			io.rchar = n
		case "wchar":
			io.wchar = n
		case "syscr":
			io.syscr = n
		case "syscw":
			io.syscw = n
		case "read_bytes":
			io.readBytes = n
		case "write_bytes":
			io.writeBytes = n
		}
		parsed++
	}
	if parsed == 0 {
		return io, fmt.Errorf("malformed /proc io: no key:value pairs")
	}
	return io, nil
}
