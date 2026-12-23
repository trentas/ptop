//go:build linux && ebpf

package bpf

import "testing"

// The ring holds a quarter second of every CPU's samples, a power of two
// from 4 MiB to 64 MiB (#221).
func TestCPUProfRingBytes(t *testing.T) {
	for _, c := range []struct {
		ncpu, hz int
		want     uint32
	}{
		{1, 99, 4 << 20},
		{4, 99, 4 << 20},
		{8, 99, 4 << 20},
		{16, 99, 8 << 20},
		{32, 99, 16 << 20},
		{4, 1000, 32 << 20},
		{192, 99, 64 << 20},
		{192, 1000, 64 << 20},
	} {
		got := cpuprofRingBytes(c.ncpu, c.hz)
		if got != c.want || got&(got-1) != 0 {
			t.Errorf("%d CPUs at %dHz: %d bytes, want %d", c.ncpu, c.hz, got, c.want)
		}
		if quarter := uint64(c.ncpu) * uint64(c.hz) * CPUProfSampleSize / 4; quarter <= 64<<20 && uint64(got) < quarter {
			t.Errorf("%d CPUs at %dHz: %d bytes hold less than a quarter second (%d)", c.ncpu, c.hz, got, quarter)
		}
	}
}
