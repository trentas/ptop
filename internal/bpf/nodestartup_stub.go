//go:build !linux || !ebpf

package bpf

import "time"

type NodeStartupTracer struct{}

func OpenNodeStartupTracer(time.Duration, func(int) map[string]uint8) (*NodeStartupTracer, error) {
	return nil, errStartupStub
}
func (*NodeStartupTracer) Made() <-chan struct{}                    { return nil }
func (*NodeStartupTracer) Poll(time.Time) ([]NodeStart, int, error) { return nil, 0, errStartupStub }
func (*NodeStartupTracer) Following() bool                          { return false }
func (*NodeStartupTracer) Counts() (NodeStartupCounts, error) {
	return NodeStartupCounts{}, errStartupStub
}
func (*NodeStartupTracer) RunTime() (time.Duration, uint64) { return 0, 0 }
func (*NodeStartupTracer) MapBytes() uint64                 { return 0 }
func (*NodeStartupTracer) Close() error                     { return nil }
