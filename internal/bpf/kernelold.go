//go:build linux && ebpf

package bpf

import (
	"errors"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
)

// needsTaskPtRegs is the load error of a program that calls bpf_task_pt_regs:
// ErrKernelTooOld where the kernel says it has no such helper, err otherwise.
// The kernel is asked, not its version: distributions backport.
func needsTaskPtRegs(err error) error {
	if errors.Is(features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs), ebpf.ErrNotSupported) {
		return ErrKernelTooOld
	}
	return err
}
