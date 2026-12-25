//go:build !linux || !ebpf

package bpf

import "errors"

type TLSVerifyTracer struct{}

func OpenTLSVerifyTracer(int, *TLSMetaTracer) (*TLSVerifyTracer, error) {
	return nil, errors.New("eBPF tlsverify tracer not available in this build")
}
func (*TLSVerifyTracer) AttachMode() string { return "" }
func (*TLSVerifyTracer) Close() error       { return nil }
