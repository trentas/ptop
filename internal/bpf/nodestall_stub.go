//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

var errNodeStallStub = errors.New("eBPF stall tracer not available in this build")

type NodeStallTracer struct{ NoGlobal, NoMemcg, NoKswapd, NoSoftirq string }

func OpenNodeStallTracer() (*NodeStallTracer, error)          { return nil, errNodeStallStub }
func (*NodeStallTracer) Softirq(bool) error                   { return errNodeStallStub }
func (*NodeStallTracer) Next() (map[uint64]*NodeStall, error) { return nil, errNodeStallStub }
func (*NodeStallTracer) Open() ([]NodeStallOpen, error)       { return nil, errNodeStallStub }
func (*NodeStallTracer) Totals() (sum NodeStallCPU, err error) {
	return sum, errNodeStallStub
}
func (*NodeStallTracer) RunTime() (d time.Duration, n uint64) { return 0, 0 }
func (*NodeStallTracer) MapBytes() uint64                     { return 0 }
func (*NodeStallTracer) Close() error                         { return nil }
