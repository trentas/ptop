//go:build linux && ebpf

package bpf

import (
	"fmt"
	"os"
	"reflect"
	"runtime"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/symbol"
)

// UprobeTrapCost is what a uprobe costs the thread that trips it on this host,
// beyond whatever the attached program itself does (#154): the trap into the
// kernel at the probed instruction. Measured, not assumed, because it differs
// by CPU and kernel by more than any constant could cover (~485ns on the
// reference arm64 VM, ~2µs on a CI amd64 runner, same kernel).
//
// A uretprobe's extra trap at the return is not measured: timing one in ptop's
// own process would mean a uretprobe on a Go function, which rewrites a return
// address the Go runtime's stack walker reads (calib.bpf.c). ReturnNs stays 0.
type UprobeTrapCost struct {
	EntryNs  float64 // a uprobe's trap, with an empty program
	ReturnNs float64 // not measured: always 0, see above
	Calls    int     // calls per measurement
}

// calibrationTarget is the function the calibration probes. It does nothing,
// and is never inlined, so a call is one probed instruction and a return.
//
//go:noinline
func calibrationTarget(x uint64) uint64 { return x + 1 }

// calibrationBody is one that checks its stack, as mallocgc does, for a probe
// past the check (goBodyAt). The kernel runs what is there on amd64, a push,
// itself; the first instruction of calibrationTarget, like most, it has the CPU
// step over, which is a second trap.
//
//go:noinline
func calibrationBody(x uint64) uint64 { return calibrationTarget(x) }

var calibrationSink uint64

const calibrationCalls = 20_000

// CalibrateUprobeTraps attaches an empty uprobe to a function in this process
// and times calls to it against calls with nothing attached. goBody is a probe
// past a Go function's stack check, whose trap can cost a third. Each figure is
// the smallest of a few rounds: noise only ever adds time. Never a uretprobe:
// see UprobeTrapCost.
func CalibrateUprobeTraps(goBody bool) (UprobeTrapCost, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return UprobeTrapCost{}, fmt.Errorf("rlimit: %w", err)
	}
	spec, _, err := loadCollectionSpec(calibBPFObj, "calib")
	if err != nil {
		return UprobeTrapCost{}, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return UprobeTrapCost{}, fmt.Errorf("load calib collection: %w", err)
	}
	defer coll.Close()

	target, name := calibrationTarget, "calibrationTarget"
	if goBody {
		target, name = calibrationBody, "calibrationBody"
	}
	off, once, err := selfFuncOffset(target)
	if err != nil {
		return UprobeTrapCost{}, err
	}
	if goBody && !once {
		return UprobeTrapCost{}, fmt.Errorf("how %s checks its stack is not recognised", name)
	}
	ex, err := link.OpenExecutable("/proc/self/exe")
	if err != nil {
		return UprobeTrapCost{}, fmt.Errorf("open own executable: %w", err)
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// The same path the probes take (#218): both end in the same trap, and on a
	// host without CAP_SYS_ADMIN the multi link is the only one there is.
	up := newUprobeLinker(spec, coll, ex, os.Getpid(), "calib_entry")
	defer up.close()
	bare := timeCalls(target)
	l, err := up.attach(uprobeSite{prog: "calib_entry", sym: name, off: off})
	if err != nil {
		return UprobeTrapCost{}, uprobeAttachError("attach calibration probe", err)
	}
	entry := timeCalls(target) - bare
	_ = l.Close()
	return UprobeTrapCost{EntryNs: max(entry, 0), Calls: calibrationCalls}, nil
}

// timeCalls is the smallest per-call time of a few rounds of calls, by this
// thread's own CPU clock: the trap is CPU time the thread spends in the kernel,
// and the clock does not count time the thread waited for a CPU. Wall time
// did, and on a busy host it read the trap a quarter too long — enough to put
// an estimate above everything the target used (#154).
func timeCalls(target func(uint64) uint64) float64 {
	var rounds []float64
	for r := 0; r < 5; r++ {
		start := threadCPU()
		for i := uint64(0); i < calibrationCalls; i++ {
			calibrationSink += target(i)
		}
		rounds = append(rounds, float64(threadCPU()-start)/calibrationCalls)
	}
	return slices.Min(rounds)
}

// threadCPU is the calling thread's CPU time in ns. The caller is locked to
// its thread.
func threadCPU() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts)
	return ts.Nano()
}

// selfFuncOffset is where in the file a function of this binary is probed, and
// whether that is past its stack check (goBodyAt). It reads .gopclntab, which
// survives `-s -w`.
func selfFuncOffset(fn any) (off uint64, once bool, err error) {
	pc := reflect.ValueOf(fn).Pointer()
	name := runtime.FuncForPC(pc).Name()
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	mod, err := symbol.OpenModule(f, "/proc/self/exe")
	if err != nil {
		return 0, false, fmt.Errorf("parse own executable: %w", err)
	}
	vaddr, _, ok := mod.FuncStart(name)
	if !ok {
		return 0, false, fmt.Errorf("%s not in own line table", name)
	}
	return goBodyAt(f, mod, name, vaddr, runtime.GOARCH)
}
