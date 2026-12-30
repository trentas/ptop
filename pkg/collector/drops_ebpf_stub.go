//go:build !linux || !ebpf

package collector

import "errors"

// DropsEBPFCollector needs eBPF, and has no other source.
type DropsEBPFCollector struct{}

func NewDropsEBPFCollector() *DropsEBPFCollector { return &DropsEBPFCollector{} }

func (*DropsEBPFCollector) SetListCap(int) {}
func (*DropsEBPFCollector) Start(int) error {
	return errors.New("eBPF drops collector not available in this build")
}
func (c *DropsEBPFCollector) StartCgroup(string) error    { return c.Start(0) }
func (*DropsEBPFCollector) Stop()                         {}
func (*DropsEBPFCollector) Subscribe() <-chan interface{} { return nil }
