//go:build linux && ebpf

package bpf

import (
	"os"
	"reflect"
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
		if runtime.GOARCH == "arm64" { // str x30, [sp, #-n]!, whatever n
			return (uint32(b[3])<<24 | uint32(b[2])<<16 | uint32(b[1])<<8 | uint32(b[0])) &^ 0x1ff000
		}
		return uint32(b[0]) // push %rbp
	}
	name := runtime.FuncForPC(reflect.ValueOf(calibrationBody).Pointer()).Name()
	if got, want := at(name), at(goMallocSymbol); got != want {
		t.Errorf("%s has %#x past its stack check, %s has %#x", name, got, goMallocSymbol, want)
	}
}
