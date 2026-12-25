//go:build !linux || !ebpf

package bpf

import "errors"

var errResolverStub = errors.New("eBPF resolver tracer not available in this build")

type ResolverTracer struct{}

func OpenResolverTracer(int) (*ResolverTracer, error)   { return nil, errResolverStub }
func (*ResolverTracer) Counts() (ResolverCounts, error) { return ResolverCounts{}, errResolverStub }
func (*ResolverTracer) Interrupt()                      {}
func (*ResolverTracer) Close() error                    { return nil }
func (*ResolverTracer) AttachMode() string              { return "" }
