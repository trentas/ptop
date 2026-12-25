//go:build linux && ebpf

package main

import (
	"testing"

	"github.com/trentas/ptop/pkg/collector"
)

// notMeasured are the subsystems with no eBPF program, and so nothing a kernel
// can refuse.
var notMeasured = map[string]bool{
	collector.SubsystemFD:      true,
	collector.SubsystemModules: true,
}

// A new collector gets a row, with an event planted for it, or a reason here.
func TestEveryCollectorHasARow(t *testing.T) {
	rows := map[string]bool{startupRow: true} // a command's: runStartupCase
	for _, c := range probeCases {
		rows[c.subsystem] = true
		if c.seen == nil {
			t.Errorf("%s plants nothing", c.name)
		}
	}
	for _, s := range collector.SubsystemNames() {
		if rows[s] == notMeasured[s] {
			t.Errorf("%s: want a row in probeCases, or an entry in notMeasured, and not both", s)
		}
	}
}
