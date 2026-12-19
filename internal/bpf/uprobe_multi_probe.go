//go:build linux && ebpf

package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// probeUprobeMulti answers whether this kernel takes a BPF_TRACE_UPROBE_MULTI
// link from this process without CAP_SYS_ADMIN (#218), by doing it: an empty
// program on a function of this process, attached and detached.
//
// It runs on a thread of its own with CAP_SYS_ADMIN cleared from that thread's
// effective set, so a root --caps answers for a setcap'd ptop rather than for
// root. The thread is never handed back to the Go scheduler: its goroutine
// exits locked, and the runtime then ends the thread, whatever its
// capabilities were left as.
func probeUprobeMulti() error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: see above
		if err := dropSysAdminOnThisThread(); err != nil {
			done <- fmt.Errorf("clear CAP_SYS_ADMIN on the probing thread: %w", err)
			return
		}
		done <- attachUprobeMultiToSelf()
	}()
	return <-done
}

func dropSysAdminOnThisThread() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	data[capSysAdmin/32].Effective &^= 1 << (capSysAdmin % 32)
	return unix.Capset(&hdr, &data[0])
}

func attachUprobeMultiToSelf() error {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(calibBPFObj))
	if err != nil {
		return fmt.Errorf("parse calib BPF object: %w", err)
	}
	p := spec.Programs["calib_entry"]
	if p == nil {
		return errors.New("program calib_entry missing")
	}
	p.AttachType = ebpf.AttachTraceUprobeMulti
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load a program for the link: %w", err)
	}
	defer coll.Close()
	off, err := selfFuncOffset(calibrationTarget)
	if err != nil {
		return err
	}
	ex, err := link.OpenExecutable("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("open own executable: %w", err)
	}
	l, err := ex.UprobeMulti(nil, coll.Programs["calib_entry"],
		&link.UprobeMultiOptions{PID: uint32(os.Getpid()), Addresses: []uint64{off}})
	if err != nil {
		return err
	}
	return l.Close()
}
