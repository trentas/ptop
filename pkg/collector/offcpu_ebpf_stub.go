//go:build !linux || !ebpf

package collector

import (
	"errors"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

type OffCPUEBPFCollector struct{}

func NewOffCPUEBPFCollector(*symbol.Debuginfod) *OffCPUEBPFCollector {
	return &OffCPUEBPFCollector{}
}

func newOffCPUEBPFCollector(*threadsShare, *symbol.Debuginfod) *OffCPUEBPFCollector {
	return &OffCPUEBPFCollector{}
}

func (*OffCPUEBPFCollector) SetListCap(int) {}
func (*OffCPUEBPFCollector) Start(int) error {
	return errors.New("offcpu eBPF not available in this build")
}
func (*OffCPUEBPFCollector) Stop()                         {}
func (*OffCPUEBPFCollector) Subscribe() <-chan interface{} { return nil }
func (*OffCPUEBPFCollector) ResolveStack(uint64) ([]symbol.Frame, bool) {
	return nil, false
}
func (*OffCPUEBPFCollector) ProcessBuildID() string { return "" }

// threadsShare is the threads tracer a Set's threads and offcpu collectors
// share; there is none to share without eBPF.
type threadsShare struct{}

func newThreadsShare(bpf.ThreadsOptions) *threadsShare { return &threadsShare{} }

func (*OffCPUEBPFCollector) graceMark(uint64) (*graceMark, error) {
	return nil, errors.New("offcpu needs eBPF")
}

func (*OffCPUEBPFCollector) graceWaits(*graceMark) (*GraceWaits, error) {
	return nil, errors.New("offcpu needs eBPF")
}
