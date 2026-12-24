//go:build !linux || !ebpf

package bpf

import "errors"

var errDNSStub = errors.New("eBPF dns tracer not available in this build")

type DNSTracer struct{}

func OpenDNSTracer(Target) (*DNSTracer, error) { return nil, errDNSStub }
func (*DNSTracer) Counts() (DNSCounts, error)  { return DNSCounts{}, errDNSStub }
func (*DNSTracer) Interrupt()                  {}
func (*DNSTracer) Close() error                { return nil }
