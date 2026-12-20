//go:build !linux || !ebpf

package bpf

import "errors"

var errThreadsStub = errors.New("eBPF threads tracer not available in this build")

type ThreadsTracer struct{}

func OpenThreadsTracer(Target) (*ThreadsTracer, error) { return nil, errThreadsStub }

// ThreadsOptions says what a ThreadsTracer loads beyond the threads probe.
type ThreadsOptions struct{ OffCPU bool }

func OpenThreadsTracerWith(Target, ThreadsOptions) (*ThreadsTracer, error) {
	return nil, errThreadsStub
}
func (*ThreadsTracer) OffCPUErr() error                           { return errThreadsStub }
func (*ThreadsTracer) OffCPUActive() bool                         { return false }
func (*ThreadsTracer) OffCPU() (OffCPUReading, error)             { return OffCPUReading{}, errThreadsStub }
func (*ThreadsTracer) ResolveOffCPUStack(int32) ([]uint64, error) { return nil, errThreadsStub }

// ShrinkOffCPUStacksForSelftest is a no-op without eBPF.
func ShrinkOffCPUStacksForSelftest(int) (restore func()) { return func() {} }
func (*ThreadsTracer) PruneDeadTIDs([]int) error         { return errThreadsStub }
func (*ThreadsTracer) Totals() (map[uint32]ThreadTotals, error) {
	return nil, errThreadsStub
}
func (*ThreadsTracer) RunqHistogram() (RunqHist, error)    { return RunqHist{}, errThreadsStub }
func (*ThreadsTracer) AsleepSince() (ThreadsAsleep, error) { return ThreadsAsleep{}, errThreadsStub }
func (*ThreadsTracer) FilterMatched() (bool, error)        { return false, errThreadsStub }
func (*ThreadsTracer) Close() error                        { return nil }

// ClosedAsleepNs fails: no tracer in this build.
func (t *ThreadsTracer) ClosedAsleepNs() (uint64, error) { return 0, errThreadsStub }
