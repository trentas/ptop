//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

var errNodeCredStub = errors.New("eBPF credential tracer not available in this build")

type NodeCredTracer struct{}

func OpenNodeCredTracer() (*NodeCredTracer, NodeCredUntold, error) {
	return nil, NodeCredUntold{}, errNodeCredStub
}
func (*NodeCredTracer) Next() (c NodeCredAccess, err error)  { return c, errNodeCredStub }
func (*NodeCredTracer) Lost() (sum NodeCredLost, err error)  { return sum, errNodeCredStub }
func (*NodeCredTracer) RunTime() (d time.Duration, n uint64) { return 0, 0 }
func (*NodeCredTracer) MapBytes() uint64                     { return 0 }
func (*NodeCredTracer) Close() error                         { return nil }
