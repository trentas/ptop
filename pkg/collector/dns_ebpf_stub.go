//go:build !linux || !ebpf

package collector

import "errors"

// DNSEBPFCollector needs eBPF, and has no other source.
type DNSEBPFCollector struct{ names *connNames }

func NewDNSEBPFCollector() *DNSEBPFCollector { return &DNSEBPFCollector{} }

func (*DNSEBPFCollector) SetListCap(int) {}
func (*DNSEBPFCollector) Start(int) error {
	return errors.New("eBPF dns collector not available in this build")
}
func (*DNSEBPFCollector) StartCgroup(string) error {
	return errors.New("eBPF dns collector not available in this build")
}
func (*DNSEBPFCollector) Stop()                         {}
func (*DNSEBPFCollector) Subscribe() <-chan interface{} { return nil }
