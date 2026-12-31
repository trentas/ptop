//go:build !linux || !ebpf

package collector

import (
	"errors"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// DBEBPFCollector needs eBPF (#213).
type DBEBPFCollector struct{}

func NewDBEBPFCollector() *DBEBPFCollector { return &DBEBPFCollector{} }

func (c *DBEBPFCollector) SetListCap(int) {}
func (c *DBEBPFCollector) Start(int) error {
	return errors.New("db eBPF: built without eBPF support")
}
func (c *DBEBPFCollector) StartCgroup(string) error {
	return errors.New("db eBPF: built without eBPF support")
}
func (c *DBEBPFCollector) Stop()                         {}
func (c *DBEBPFCollector) Subscribe() <-chan interface{} { return nil }
func (c *DBEBPFCollector) ProbeCost() (bpf.ProbeCostCounters, error) {
	return bpf.ProbeCostCounters{}, errors.New("not running")
}
func (c *DBEBPFCollector) ShedWaits() bool                  { return false }
func (c *DBEBPFCollector) TargetCPU() (time.Duration, bool) { return 0, false }
