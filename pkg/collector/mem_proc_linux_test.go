//go:build linux

package collector

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// #205: the field the TUI called "Heap" was the data segment's virtual size.
// Mapping 1 GiB and touching 64 MiB of it moves the two quantities apart by
// a factor of 16, and each field must follow its own.
func TestProcMemNamesWhatItMeasures(t *testing.T) {
	const mapped, touched = 1 << 30, 64 << 20
	before, err := readProcMem(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if !before.AnonKnown || !before.DataKnown {
		t.Fatalf("anon known %v, data known %v: both are read on Linux", before.AnonKnown, before.DataKnown)
	}
	mem, err := unix.Mmap(-1, 0, mapped, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Skipf("cannot map 1 GiB here: %v", err)
	}
	defer unix.Munmap(mem)
	for i := 0; i < touched; i += os.Getpagesize() {
		mem[i] = 1
	}
	after, err := readProcMem(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	data := int64(after.DataBytes) - int64(before.DataBytes)
	if data < mapped || data > mapped+touched {
		t.Errorf("data segment grew %d MiB, want the 1024 mapped", data>>20)
	}
	anon := int64(after.AnonBytes) - int64(before.AnonBytes)
	if anon < touched*7/8 || anon > 4*touched {
		t.Errorf("anon RSS grew %d MiB, want about the 64 touched", anon>>20)
	}
	if after.HeapBytes != after.DataBytes {
		t.Errorf("deprecated HeapBytes %d, want the value it always held, %d", after.HeapBytes, after.DataBytes)
	}
}

func TestStatusKB(t *testing.T) {
	const status = "Name:\tptop\nVmRSS:\t  20480 kB\nRssAnon:\t   12288 kB\nRssFile:\t    8192 kB\n"
	if v, ok := statusKB(status, "RssAnon:"); !ok || v != 12288<<10 {
		t.Errorf("RssAnon = %d, %v", v, ok)
	}
	// A kernel thread has no mm, and no RssAnon line.
	if _, ok := statusKB("Name:\tkthreadd\n", "RssAnon:"); ok {
		t.Error("a missing line read as a value")
	}
}
