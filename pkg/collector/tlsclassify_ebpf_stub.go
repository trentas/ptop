//go:build !linux || !ebpf

package collector

import "errors"

// Stub: --tls-classify is eBPF-only (libssl uprobes), opt-in, and never
// simulated (#216).

type TLSClassifyCollector struct{}

func NewTLSClassifyCollector() *TLSClassifyCollector { return &TLSClassifyCollector{} }

func (*TLSClassifyCollector) Start(int) error {
	return errors.New("eBPF tls collector not available in this build")
}

func (*TLSClassifyCollector) Stop() {}

func (*TLSClassifyCollector) Subscribe() <-chan interface{} { return nil }
