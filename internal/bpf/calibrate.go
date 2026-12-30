//go:build linux && ebpf

package bpf

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// UprobeTrapCost is what a uprobe costs the thread that trips it on this host,
// beyond whatever the attached program itself does (#154): the trap into the
// kernel at the probed instruction. Measured, not assumed, because it differs
// by CPU and kernel by more than any constant could cover (~485ns on the
// reference arm64 VM, ~2µs on a CI amd64 runner, same kernel).
//
// A uretprobe's extra trap at the return is not measured. ReturnNs stays 0.
type UprobeTrapCost struct {
	EntryNs  float64 // a uprobe's trap, with an empty program
	ReturnNs float64 // not measured: always 0, see above
	Calls    int     // calls per measurement
}

// CalibrateUprobeTraps attaches an empty uprobe to a function of a process of
// its own (calibproc.go) and times calls to it against calls with nothing
// attached. goBody is a probe past a Go function's stack check, whose trap can
// cost a third. ptop carries no probe itself: what goes wrong at one ends the
// process it is in (#379).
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

	proc, err := startCalibProcess()
	if err != nil {
		return UprobeTrapCost{}, err
	}
	defer proc.close()
	ex, err := link.OpenExecutable(calibPath(proc.file))
	if err != nil {
		return UprobeTrapCost{}, fmt.Errorf("open the calibration's executable: %w", err)
	}
	bare, err := proc.perCall(goBody)
	if err != nil {
		return UprobeTrapCost{}, err
	}
	// The same path the probes take (#218): both end in the same trap, and on a
	// host without CAP_SYS_ADMIN the multi link is the only one there is.
	up := newUprobeLinker(spec, coll, ex, proc.pid(), "calib_entry")
	defer up.close()
	l, err := up.attach(uprobeSite{prog: "calib_entry", sym: "the calibration's function", off: calibOffset(goBody)})
	if err != nil {
		// A process that is gone takes no probe: that it went is the reason.
		if _, gone := proc.perCall(goBody); gone != nil {
			return UprobeTrapCost{}, gone
		}
		return UprobeTrapCost{}, uprobeAttachError("attach calibration probe", err)
	}
	defer l.Close()
	probed, err := proc.perCall(goBody)
	if err != nil {
		return UprobeTrapCost{}, err
	}
	return UprobeTrapCost{EntryNs: max(probed-bare, 0), Calls: calibrationCalls}, nil
}
