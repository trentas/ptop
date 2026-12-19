//go:build linux && ebpf

package bpf

import (
	"bytes"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

// The offcpu maps are read into Go structs by size, so a field added on one
// side and not the other reads garbage, silently. The compiled objects say
// what the programs use (#228).
func TestOffCPUMapsMatchTheGoLayouts(t *testing.T) {
	if len(threadsBPFObj) == 0 || len(offcpuBPFObj) == 0 {
		t.Skip("no compiled objects for this architecture")
	}
	threads, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(threadsBPFObj))
	if err != nil {
		t.Fatal(err)
	}
	offcpu, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(offcpuBPFObj))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		spec       *ebpf.CollectionSpec
		obj, name  string
		key, value uintptr
	}{
		{threads, "threads", "tid_state", 4, unsafe.Sizeof(ThreadState{})},
		{offcpu, "offcpu", "tid_state", 4, unsafe.Sizeof(ThreadState{})},
		{threads, "threads", "offcpu_classes", unsafe.Sizeof(OffCPUClass(0)), unsafe.Sizeof(OffCPUClassStat{})},
		{threads, "threads", "offcpu_zero", 4, unsafe.Sizeof(OffCPUClassStat{})},
		{threads, "threads", "offcpu_sites", unsafe.Sizeof(OffCPUSiteKey{}), unsafe.Sizeof(OffCPUSiteStat{})},
		{offcpu, "offcpu", "offcpu_stacks", 4, offcpuStackDepth * 8},
	} {
		m := tc.spec.Maps[tc.name]
		if m == nil {
			t.Errorf("%s.bpf.o has no %s map", tc.obj, tc.name)
			continue
		}
		if uintptr(m.KeySize) != tc.key || uintptr(m.ValueSize) != tc.value {
			t.Errorf("%s.bpf.o %s: key %d value %d, the Go side reads key %d value %d",
				tc.obj, tc.name, m.KeySize, m.ValueSize, tc.key, tc.value)
		}
	}
	// The classifier runs on the threads object's maps: both copies must be
	// one map, or the replacement is refused at load.
	for _, name := range []string{"tid_state", "offcpu_pending"} {
		a, b := threads.Maps[name], offcpu.Maps[name]
		if a == nil || b == nil {
			t.Errorf("%s missing from an object", name)
			continue
		}
		if a.Type != b.Type || a.KeySize != b.KeySize || a.ValueSize != b.ValueSize || a.MaxEntries != b.MaxEntries {
			t.Errorf("%s differs between the objects: %v/%d/%d/%d against %v/%d/%d/%d", name,
				a.Type, a.KeySize, a.ValueSize, a.MaxEntries, b.Type, b.KeySize, b.ValueSize, b.MaxEntries)
		}
	}
}
