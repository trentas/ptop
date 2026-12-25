//go:build !linux || !ebpf

package bpf

import "errors"

var errTLSMetaStub = errors.New("eBPF tlsmeta tracer not available in this build")

type TLSMetaTracer struct{}

func OpenTLSMetaTracer(Target) (*TLSMetaTracer, error) { return nil, errTLSMetaStub }
func (*TLSMetaTracer) Counts() (TLSMetaCounts, error)  { return TLSMetaCounts{}, errTLSMetaStub }
func (*TLSMetaTracer) Interrupt()                      {}
func (*TLSMetaTracer) Close() error                    { return nil }
