//go:build linux && ebpf

package bpf

import (
	"encoding/binary"
	"os"
	"runtime"
	"testing"

	"github.com/trentas/ptop/pkg/symbol"
)

// The trap is calibrated on the instruction the heap probe is on. The kernel
// runs some itself and has the CPU step over the others, at three times the cost.
func TestCalibrationIsOnTheHeapProbesInstruction(t *testing.T) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	mod, err := symbol.OpenModule(f, "/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	opcode := func(b []byte) uint32 {
		if runtime.GOARCH == "arm64" { // str x30, [sp, #-n]!, whatever n
			return binary.LittleEndian.Uint32(b) &^ 0x1ff000
		}
		return uint32(b[0]) // push %rbp
	}
	at := func(name string) uint32 {
		vaddr, _, ok := mod.FuncStart(name)
		if !ok {
			t.Fatalf("no %s", name)
		}
		off, once, err := goBodyAt(f, mod, name, vaddr, runtime.GOARCH)
		if err != nil || !once {
			t.Fatalf("%s: once %v, %v", name, once, err)
		}
		b := make([]byte, 4)
		if _, err := f.ReadAt(b, int64(off)); err != nil {
			t.Fatal(err)
		}
		return opcode(b)
	}
	image, ok := calibELF(runtime.GOARCH)
	if !ok {
		t.Skipf("no calibration program for %s", runtime.GOARCH)
	}
	if got, want := opcode(image[calibOffset(true):]), at(goMallocSymbol); got != want {
		t.Errorf("the calibration's probe is on %#x, %s has %#x past its stack check", got, goMallocSymbol, want)
	}
}
