//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"io"
)

type NodeTracer struct{ Gaps []string }

func OpenNodeTracer() (*NodeTracer, error) {
	return nil, errors.New("node mode needs eBPF, which this build does not have")
}
func (*NodeTracer) Next() (NodeRecord, error) { return NodeRecord{}, io.EOF }
func (*NodeTracer) Flush() error              { return nil }
func (*NodeTracer) Lost() map[NodeKind]uint64 { return nil }
func (*NodeTracer) Close() error              { return nil }

var ErrNodeFlushed = errors.New("node ring flushed")
