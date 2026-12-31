//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"io"
	"net/netip"
	"time"
)

type NodeTracer struct{ Gaps []string }

// NodeOptions is what a NodeTracer watches.
type NodeOptions struct {
	Core, Failures, Syscalls, Disk, Flows bool
	AggInterval                           time.Duration
}

func OpenNodeTracer(NodeOptions) (*NodeTracer, error) {
	return nil, errors.New("node mode needs eBPF, which this build does not have")
}
func (*NodeTracer) Next() (NodeRecord, error)                  { return NodeRecord{}, io.EOF }
func (*NodeTracer) Flush() error                               { return nil }
func (*NodeTracer) NextDNS() (NodeDNSEvent, error)             { return NodeDNSEvent{}, io.EOF }
func (*NodeTracer) DNSLeftOut() uint64                         { return 0 }
func (*NodeTracer) HasDropReason(string) bool                  { return false }
func (*NodeTracer) DropsLeftOut() map[NodeKind]uint64          { return nil }
func (*NodeTracer) Lost() map[NodeKind]uint64                  { return nil }
func (*NodeTracer) Attach(NodeHook) error                      { return nil }
func (*NodeTracer) Detach(NodeHook)                            {}
func (*NodeTracer) AttachLate() []NodeHook                     { return nil }
func (*NodeTracer) WatchFailures(bool)                         {}
func (*NodeTracer) WatchSyscalls(bool)                         {}
func (*NodeTracer) SyscallArgs() bool                          { return false }
func (*NodeTracer) SetMachineAddrs(uint32, []netip.Addr) error { return nil }
func (*NodeTracer) Attached(NodeHook) bool                     { return false }
func (*NodeTracer) Cost() (NodeCost, error)                    { return NodeCost{}, nil }
func (*NodeTracer) MapBytes() uint64                           { return 0 }
func (*NodeTracer) AggInterval() time.Duration                 { return NodeAggInterval }
func (*NodeTracer) Skipped() map[NodeHook]uint64               { return nil }
func (*NodeTracer) Missing() map[NodeHook]string               { return nil }
func (*NodeTracer) Aggregates(time.Duration, bool) (ended, open []NodeAggregate, err error) {
	return nil, nil, nil
}
func (*NodeTracer) DiskWrites(time.Duration, bool) (ended, open []NodeDiskWrite, err error) {
	return nil, nil, nil
}
func (*NodeTracer) Flows(time.Duration, bool) (ended, open []NodeFlow, err error) {
	return nil, nil, nil
}
func (*NodeTracer) FlowTranslations() string { return "" }
func (*NodeTracer) Close() error             { return nil }

var ErrNodeFlushed = errors.New("node ring flushed")
