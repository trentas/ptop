//go:build linux && ebpf

package collector

import "github.com/trentas/ptop/internal/bpf"

// startTree starts a population collector on a command's tree followed in the
// kernel (#226): what StartCgroup starts, on bpf.TargetTree. Each keeps its
// cgroup scope's degradation, and for the same reason: a tree has no single
// /proc/<pid> to read.
func (c *CPUEBPFCollector) startTree(t bpf.Target) error      { return c.start(t) }
func (c *SyscallsEBPFCollector) startTree(t bpf.Target) error { return c.start(t) }
func (c *IOEBPFCollector) startTree(t bpf.Target) error       { return c.start(t, 0) }
func (c *NetworkEBPFCollector) startTree(t bpf.Target) error  { return c.start(t, 0) }
func (c *FutexEBPFCollector) startTree(t bpf.Target) error    { return c.start(t, 0) }
func (c *SecurityEBPFCollector) startTree(t bpf.Target) error { return c.start(t, 0) }
