//go:build linux && ebpf

package bpf

import (
	"bytes"
	"reflect"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

// A snapshot's records are copied into WaitsTask byte for byte (#244), so its
// layout must be the program's struct waits_task. The struct types only a
// local, so the object's BTF does not carry it: waits.bpf.c asserts these
// same numbers at compile time.
func TestWaitsTaskMatchesTheProgramsLayout(t *testing.T) {
	var w WaitsTask
	if got := unsafe.Sizeof(w); got != 104 {
		t.Fatalf("WaitsTask is %d bytes, the program's struct is 104", got)
	}
	for _, f := range []struct {
		name      string
		got, want uintptr
	}{
		{"args", unsafe.Offsetof(w.Args), 16},
		{"pc", unsafe.Offsetof(w.PC), 40},
		{"lr", unsafe.Offsetof(w.LR), 64},
		{"comm", unsafe.Offsetof(w.Comm), 72},
		{"jiffies", unsafe.Offsetof(w.Jiffies), 88},
		{"switches", unsafe.Offsetof(w.Switches), 96},
	} {
		if f.got != f.want {
			t.Errorf("WaitsTask's %s at %d, the program's at %d", f.name, f.got, f.want)
		}
	}
	if len(waitsBPFObj) == 0 {
		return
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(waitsBPFObj))
	if err != nil {
		t.Fatal(err)
	}
	if m := spec.Maps["waits_cfg"]; m == nil || m.ValueSize != uint32(unsafe.Sizeof(struct{ NsInum, Tgid uint32 }{})) {
		t.Errorf("waits_cfg: %+v, the loader writes 8 bytes", m)
	}
}

// The socket iterator's records are copied the same way.
func TestWaitsSockMatchesTheProgramsLayout(t *testing.T) {
	var s WaitsSock
	if got := unsafe.Sizeof(s); got != 104 {
		t.Fatalf("WaitsSock is %d bytes, the program's struct is 104", got)
	}
	for _, f := range []struct {
		name      string
		got, want uintptr
	}{
		{"lsndtime", unsafe.Offsetof(s.LsndTime), 12},
		{"data_segs_in", unsafe.Offsetof(s.DataSegsIn), 44},
		{"saddr", unsafe.Offsetof(s.Saddr), 52},
		{"snd_wl1", unsafe.Offsetof(s.SndWl1), 84},
		{"ino", unsafe.Offsetof(s.Ino), 88},
		{"jiffies", unsafe.Offsetof(s.Jiffies), 96},
	} {
		if f.got != f.want {
			t.Errorf("WaitsSock's %s at %d, the program's at %d", f.name, f.got, f.want)
		}
	}
}

// A record copied in is the record the program wrote.
func TestDecodeWaitsTasks(t *testing.T) {
	in := []WaitsTask{{TID: 7, State: TaskInterruptible, Nr: 98, Args: [3]uint64{0x10, 128, 2}, PC: 0x400, LR: 0x500}, {TID: 8, Nr: -1}}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&in[0])), len(in)*int(unsafe.Sizeof(in[0])))
	out, err := decodeWaitsTasks(append([]byte(nil), raw...))
	if err != nil || !reflect.DeepEqual(out, in) {
		t.Errorf("decoded %+v, %v; want %+v", out, err, in)
	}
	if _, err := decodeWaitsTasks(raw[:len(raw)-1]); err == nil {
		t.Error("a torn record decoded")
	}
	if out, err := decodeWaitsTasks(nil); err != nil || len(out) != 0 {
		t.Errorf("no records: %v, %v", out, err)
	}
}
