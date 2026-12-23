//go:build !linux || !ebpf

package bpf

import "errors"

var errCPUProfStub = errors.New("eBPF cpu profiler not available in this build (requires Linux + -tags=ebpf)")

type CPUProfiler struct{}

// CPUProfRate mirrors the real type so consumers compile on every platform.
type CPUProfRate struct {
	Fired uint64
	Hit   uint64
	Lost  uint64
}

// CPUProfSample mirrors the real type.
type CPUProfSample struct {
	Kernel         bool
	Regs           bool
	PC, SP, FP, LR uint64
	Base           uint64
	Stack          []byte
	FPStack        []uint64
}

// ErrClosed mirrors the real sentinel.
var ErrClosed = errors.New("cpuprof: closed")

func OpenCPUProfiler(Target, int) (*CPUProfiler, error) { return nil, errCPUProfStub }
func (*CPUProfiler) Read(*CPUProfSample) error          { return ErrClosed }
func (*CPUProfiler) Rate() (CPUProfRate, error)         { return CPUProfRate{}, errCPUProfStub }
func (*CPUProfiler) TaskRegs() bool                     { return false }
func (*CPUProfiler) RequestedHz() int                   { return 0 }
func (*CPUProfiler) NumCPU() int                        { return 0 }
func (*CPUProfiler) Close() error                       { return nil }

// NoTaskRegsForSelftest mirrors the real hook.
func NoTaskRegsForSelftest(bool) {}
