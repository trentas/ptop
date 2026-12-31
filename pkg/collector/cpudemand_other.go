//go:build !linux

package collector

import "errors"

// CPUDemandCollector needs cgroup v2.
type CPUDemandCollector struct{}

func NewCPUDemandCollector() *CPUDemandCollector { return &CPUDemandCollector{} }

var errNoCPUDemand = errors.New("CPU per enforcement period is read from cgroup v2, Linux only")

func (*CPUDemandCollector) Start(int) error               { return errNoCPUDemand }
func (*CPUDemandCollector) StartCgroup(string) error      { return errNoCPUDemand }
func (*CPUDemandCollector) Stop()                         {}
func (*CPUDemandCollector) Subscribe() <-chan interface{} { return nil }
func (*CPUDemandCollector) Caveat() string                { return "" }
