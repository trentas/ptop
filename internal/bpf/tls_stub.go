//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"io"

	"github.com/cilium/ebpf/ringbuf"
)

var errTLSStub = errors.New("eBPF tls tracer not available in this build")

type TLSTracer struct{}

func OpenTLSTracer(int, int) (*TLSTracer, error) { return nil, errTLSStub }
func (*TLSTracer) Next() (TLSEventRecord, error) { return TLSEventRecord{}, io.EOF }
func (*TLSTracer) Close() error                  { return nil }

// ReadRaw and Lost fail: nothing attaches in this build.
func (*TLSTracer) ReadRaw(*ringbuf.Record) error { return io.EOF }
func (*TLSTracer) Lost() (TLSLost, error)        { return TLSLost{}, errTLSStub }
func (*TLSTracer) Interrupt()                    {}

// AttachMode is empty: nothing attaches in this build.
func (t *TLSTracer) AttachMode() string { return "" }
