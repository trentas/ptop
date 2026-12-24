package bpf

import (
	"encoding/binary"
	"testing"
)

func TestParseStackCopy(t *testing.T) {
	b := make([]byte, stackCopySize)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 7<<40|3)
	le.PutUint64(b[8:], 0xa0a0)
	fp := int32(-14)
	le.PutUint32(b[16:], uint32(fp))
	le.PutUint32(b[20:], 1<<22) // a quarter
	le.PutUint32(b[24:], 4096)
	for i, v := range []uint64{1, 2, 3, 4, 0x7000} {
		le.PutUint64(b[32+8*i:], v)
	}
	b[72] = 0x5a
	var c StackCopy
	err := parseStackCopy(b, &c)
	if err != nil || c.ID != 7<<40|3 || c.Aux != 0xa0a0 || c.FPStack != -14 || c.Weight != 4 ||
		c.PC != 1 || c.SP != 2 || c.FP != 3 || c.LR != 4 || c.Base != 0x7000 ||
		len(c.Stack) != 4096 || c.Stack[0] != 0x5a {
		t.Errorf("%v %+v", err, c)
	}
	if parseStackCopy(b[:40], &c) == nil {
		t.Error("a short record was taken")
	}
	le.PutUint32(b[20:], 0)
	if parseStackCopy(b, &c) == nil {
		t.Error("a copy taken with probability 0 was taken: its weight is infinite")
	}
	le.PutUint32(b[20:], 1<<24)
	le.PutUint32(b[24:], 1<<20)
	if parseStackCopy(b, &c) == nil {
		t.Error("more stack than the record holds")
	}
}

func TestStackCopyBudget(t *testing.T) {
	for _, tc := range []struct{ ncpu, want int }{{1, 25}, {4, 25}, {8, 12}, {20, 5}, {256, 5}} {
		if got := int(stackCopyBudget(tc.ncpu)); got != tc.want {
			t.Errorf("%d CPUs: %d copies a window, want %d", tc.ncpu, got, tc.want)
		}
	}
	for _, n := range []int{1, 4, 64, 1024} {
		r := stackCopyRingBytes(n)
		if r&(r-1) != 0 || r < 1<<20 || r > 16<<20 {
			t.Errorf("%d CPUs: a ring of %d bytes", n, r)
		}
	}
}
