//go:build !linux || !ebpf

package collector

import (
	"errors"

	"github.com/trentas/ptop/internal/bpf"
)

// errTreeStub: a command's tree followed in the kernel is an eBPF feature (#226).
var errTreeStub = errors.New("a command's tree followed in the kernel needs eBPF, not available in this build")

func (*CPUEBPFCollector) startTree(bpf.Target) error      { return errTreeStub }
func (*SyscallsEBPFCollector) startTree(bpf.Target) error { return errTreeStub }
func (*IOEBPFCollector) startTree(bpf.Target) error       { return errTreeStub }
func (*NetworkEBPFCollector) startTree(bpf.Target) error  { return errTreeStub }
func (*FutexEBPFCollector) startTree(bpf.Target) error    { return errTreeStub }
func (*SecurityEBPFCollector) startTree(bpf.Target) error { return errTreeStub }
