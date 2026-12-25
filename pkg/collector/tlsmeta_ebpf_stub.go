//go:build !linux || !ebpf

package collector

import "errors"

// TLSMetaEBPFCollector needs eBPF, and has no other source.
type TLSMetaEBPFCollector struct{}

func NewTLSMetaEBPFCollector() *TLSMetaEBPFCollector { return &TLSMetaEBPFCollector{} }

func (*TLSMetaEBPFCollector) Start(int) error {
	return errors.New("eBPF tlsmeta collector not available in this build")
}
func (*TLSMetaEBPFCollector) StartCgroup(string) error {
	return errors.New("eBPF tlsmeta collector not available in this build")
}
func (*TLSMetaEBPFCollector) Stop()                         {}
func (*TLSMetaEBPFCollector) Subscribe() <-chan interface{} { return nil }
