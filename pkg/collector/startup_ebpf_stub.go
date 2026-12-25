//go:build !linux || !ebpf

package collector

import (
	"errors"
	"time"
)

// StartupEBPFCollector needs eBPF, and has no other source.
type StartupEBPFCollector struct{}

func NewStartupEBPFCollector(time.Duration) *StartupEBPFCollector { return &StartupEBPFCollector{} }

func (*StartupEBPFCollector) SetListCap(int) {}
func (*StartupEBPFCollector) Start(int) error {
	return errors.New("eBPF startup collector not available in this build")
}
func (*StartupEBPFCollector) StartCgroup(string) error {
	return errors.New("eBPF startup collector not available in this build")
}
func (*StartupEBPFCollector) Stop()                         {}
func (*StartupEBPFCollector) Subscribe() <-chan interface{} { return nil }
