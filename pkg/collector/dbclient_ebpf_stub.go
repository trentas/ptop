//go:build !linux || !ebpf

package collector

import "errors"

// DBClientEBPFCollector needs eBPF, and has no other source.
type DBClientEBPFCollector struct{}

func NewDBClientEBPFCollector([]DBPeer) *DBClientEBPFCollector { return &DBClientEBPFCollector{} }

func (*DBClientEBPFCollector) SetListCap(int) {}
func (*DBClientEBPFCollector) Start(int) error {
	return errors.New("eBPF dbclient collector not available in this build")
}
func (c *DBClientEBPFCollector) StartCgroup(string) error    { return c.Start(0) }
func (*DBClientEBPFCollector) Stop()                         {}
func (*DBClientEBPFCollector) Subscribe() <-chan interface{} { return nil }
