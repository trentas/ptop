//go:build !linux || !ebpf

package bpf

import "errors"

// Stub for non-Linux or builds without `-tags=ebpf`. Same shape as the real
// version. Lets the rest of the project import `internal/bpf` from any host
// without breaking the build. At runtime, OpenSyscallTracer fails early and
// the model falls back to simulation.

var errSyscallsStub = errors.New("eBPF syscalls not available in this build (requires Linux + -tags=ebpf)")

type SyscallStat struct {
	Count      uint64
	TotalLatNs uint64
	Errors     uint64
	Unkeyed    uint64
}

type SyscallErrorKey struct {
	SyscallID uint32
	Errno     uint16
	Class     uint8
	Flags     uint8
}

type SyscallErrorStat struct {
	Count   uint64
	FirstNs uint64
	LastNs  uint64
}

const (
	SyscallErrNonblock  = 1
	SyscallErrorKeysMax = 1024
)

func SyscallErrorKeysForSelftest(uint32) (restore func()) { return func() {} }

type SyscallTracer struct{}

func OpenSyscallTracer(Target) (*SyscallTracer, error) {
	return nil, errSyscallsStub
}

func (t *SyscallTracer) Stats() (map[uint32]SyscallStat, error) {
	return nil, errSyscallsStub
}

func (t *SyscallTracer) FdClassStats() (map[uint32]map[string]SyscallStat, error) {
	return nil, nil
}

func (t *SyscallTracer) ErrorStats() (map[SyscallErrorKey]SyscallErrorStat, error) {
	return nil, errSyscallsStub
}

func (t *SyscallTracer) SetPathClasses(map[string]uint8) error {
	return errSyscallsStub
}

func (t *SyscallTracer) Close() error {
	return nil
}
