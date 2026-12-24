//go:build !linux || !ebpf

package collector

import "errors"

// ResolverEBPFCollector needs eBPF, and has no other source.
type ResolverEBPFCollector struct{ names *connNames }

func NewResolverEBPFCollector() *ResolverEBPFCollector { return &ResolverEBPFCollector{} }

func (*ResolverEBPFCollector) SetListCap(int) {}
func (*ResolverEBPFCollector) Start(int) error {
	return errors.New("eBPF resolver collector not available in this build")
}
func (*ResolverEBPFCollector) Stop()                         {}
func (*ResolverEBPFCollector) Subscribe() <-chan interface{} { return nil }
