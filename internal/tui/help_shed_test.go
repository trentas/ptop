package tui

import (
	"reflect"
	"testing"

	"github.com/trentas/ptop/pkg/collector"
)

// The feed row totals what the collectors shed and names each probe once.
func TestShedSummary(t *testing.T) {
	counts := []collector.ShedCount{
		{Probe: "io", Type: reflect.TypeOf(collector.FSEvent{}), Count: 451},
		{Probe: "io", Type: reflect.TypeOf(collector.IOWaitSample{}), Count: 2},
		{Probe: "security", Type: reflect.TypeOf(collector.SecurityEvent{}), Count: 7},
	}
	if n, probes := shedSummary(counts); n != 460 || probes != "io,security" {
		t.Errorf("shedSummary = %d, %q, want 460, \"io,security\"", n, probes)
	}
	if n, probes := shedSummary(nil); n != 0 || probes != "" {
		t.Errorf("shedSummary(nil) = %d, %q, want nothing", n, probes)
	}
}
