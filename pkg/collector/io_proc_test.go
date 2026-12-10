//go:build linux

package collector

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const sampleProcIO = `rchar: 1024000
wchar: 512000
syscr: 250
syscw: 100
read_bytes: 819200
write_bytes: 409600
cancelled_write_bytes: 0
`

func TestParseProcIO_basic(t *testing.T) {
	io, err := parseProcIO([]byte(sampleProcIO))
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if io.rchar != 1024000 {
		t.Errorf("rchar=%d", io.rchar)
	}
	if io.wchar != 512000 {
		t.Errorf("wchar=%d", io.wchar)
	}
	if io.syscr != 250 {
		t.Errorf("syscr=%d", io.syscr)
	}
	if io.syscw != 100 {
		t.Errorf("syscw=%d", io.syscw)
	}
	if io.readBytes != 819200 {
		t.Errorf("readBytes=%d", io.readBytes)
	}
	if io.writeBytes != 409600 {
		t.Errorf("writeBytes=%d", io.writeBytes)
	}
}

func TestParseProcIO_extraWhitespace(t *testing.T) {
	// Some distros use tab; some variants have duplicated spaces
	noisy := "rchar:\t1000\n  wchar:    2000  \nsyscr:50\n"
	io, err := parseProcIO([]byte(noisy))
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if io.rchar != 1000 || io.wchar != 2000 || io.syscr != 50 {
		t.Errorf("tolerant parsing failed: rchar=%d wchar=%d syscr=%d", io.rchar, io.wchar, io.syscr)
	}
}

func TestParseProcIO_malformed(t *testing.T) {
	if _, err := parseProcIO([]byte("garbage no colons")); err == nil {
		t.Error("expected error for input without key:value pairs")
	}
}

func TestParseProcIO_unknownFieldsIgnored(t *testing.T) {
	mixed := "rchar: 100\nfuture_field: 999\nwchar: 200\n"
	io, err := parseProcIO([]byte(mixed))
	if err != nil {
		t.Fatalf("error: %v", err)
	}
	if io.rchar != 100 || io.wchar != 200 {
		t.Errorf("known fields not parsed: rchar=%d wchar=%d", io.rchar, io.wchar)
	}
}

// The totals are the syscall layer's, so a read served from the page cache
// counts. Planted: 4 MiB written and read back through one fd, all of it
// cached, so the disk layer may well see none of the reads.
func TestIOThroughputTotalsCountCachedReads(t *testing.T) {
	const n = 4 << 20
	path := filepath.Join(t.TempDir(), "planted")
	if err := os.WriteFile(path, bytes.Repeat([]byte{'x'}, n), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewIOThroughputCollector()
	c.pid = os.Getpid()
	before, err := c.sample()
	if err != nil {
		t.Skipf("/proc/self/io unreadable here: %v", err)
	}
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	after, err := c.sample()
	if err != nil {
		t.Fatal(err)
	}
	if !after.SyscallCounts {
		t.Error("SyscallCounts false on Linux: the TUI would show rchar/syscr as unmeasured")
	}
	if got := after.ReadBytes - before.ReadBytes; got < n {
		t.Errorf("ReadBytes grew by %d over a %d-byte read", got, n)
	}
	if after.ReadOps <= before.ReadOps {
		t.Errorf("ReadOps did not grow: %d -> %d", before.ReadOps, after.ReadOps)
	}
	if after.DiskWriteBytes < before.DiskWriteBytes || after.DiskReadBytes < before.DiskReadBytes {
		t.Error("a disk total went down between two readings")
	}
}
