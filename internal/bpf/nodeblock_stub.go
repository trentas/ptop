//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

var errNodeBlockStub = errors.New("eBPF block tracer not available in this build")

type NodeBlockTracer struct{}

func OpenNodeBlockTracer() (*NodeBlockTracer, error)          { return nil, errNodeBlockStub }
func (*NodeBlockTracer) Next() (b NodeBlock, err error)       { return b, errNodeBlockStub }
func (*NodeBlockTracer) Open() ([]NodeBlockOpen, error)       { return nil, errNodeBlockStub }
func (*NodeBlockTracer) Lost() (sum NodeBlockLost, err error) { return sum, errNodeBlockStub }
func (*NodeBlockTracer) RunTime() (d time.Duration, n uint64) { return 0, 0 }
func (*NodeBlockTracer) MapBytes() uint64                     { return 0 }
func (*NodeBlockTracer) Close() error                         { return nil }
