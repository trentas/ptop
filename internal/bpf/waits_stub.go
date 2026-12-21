//go:build !linux || !ebpf

package bpf

import "errors"

var errWaitsStub = errors.New("eBPF waits iterator not available in this build")

type WaitsTracer struct{}

func OpenWaitsTracer(int) (*WaitsTracer, error)     { return nil, errWaitsStub }
func (*WaitsTracer) Snapshot() ([]WaitsTask, error) { return nil, errWaitsStub }
func (*WaitsTracer) Close() error                   { return nil }
func (*WaitsTracer) Caveat() string                 { return "" }
func (*WaitsTracer) Sockets() ([]WaitsSock, error)  { return nil, errWaitsStub }
func (*WaitsTracer) SocketsError() string           { return errWaitsStub.Error() }

func UnscopedWaitsForSelftest() (restore func()) { return func() {} }
