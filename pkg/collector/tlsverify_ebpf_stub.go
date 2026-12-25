//go:build !linux || !ebpf

package collector

import (
	"errors"

	"github.com/trentas/ptop/pkg/symbol"
)

// TLSVerifyEBPFCollector needs eBPF, and has no other source.
type TLSVerifyEBPFCollector struct{}

func NewTLSVerifyEBPFCollector(*TLSMetaEBPFCollector, *symbol.Debuginfod) *TLSVerifyEBPFCollector {
	return &TLSVerifyEBPFCollector{}
}

func (*TLSVerifyEBPFCollector) Start(int) error {
	return errors.New("eBPF tlsverify collector not available in this build")
}
func (*TLSVerifyEBPFCollector) Stop()                         {}
func (*TLSVerifyEBPFCollector) Subscribe() <-chan interface{} { return nil }
