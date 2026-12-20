//go:build !linux || !ebpf

package collector

import (
	"errors"
	"time"

	"github.com/trentas/ptop/pkg/symbol"
)

type WaitsEBPFCollector struct{}

func NewWaitsEBPFCollector(*symbol.Debuginfod) *WaitsEBPFCollector { return &WaitsEBPFCollector{} }

func newWaitsEBPFCollector(*threadsShare, *symbol.Debuginfod) *WaitsEBPFCollector {
	return &WaitsEBPFCollector{}
}

func (*WaitsEBPFCollector) SetListCap(int)             {}
func (*WaitsEBPFCollector) SetThreshold(time.Duration) {}
func (*WaitsEBPFCollector) Start(int) error {
	return errors.New("waits eBPF not available in this build")
}
func (*WaitsEBPFCollector) Stop()                         {}
func (*WaitsEBPFCollector) Subscribe() <-chan interface{} { return nil }
func (*WaitsEBPFCollector) Caveat() string                { return "" }
