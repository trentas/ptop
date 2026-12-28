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

// WaitsScanner reads many processes' threads and sockets, one after another.
type WaitsScanner struct{}

func OpenWaitsScanner() (*WaitsScanner, error) { return nil, errWaitsStub }
func (*WaitsScanner) Read(int, bool) ([]WaitsTask, []WaitsSock, error) {
	return nil, nil, errWaitsStub
}
func (*WaitsScanner) Close() error { return nil }

func UnscopedWaitsForSelftest() (restore func()) { return func() {} }
