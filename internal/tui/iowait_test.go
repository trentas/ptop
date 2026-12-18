package tui

import (
	"strings"
	"testing"

	"github.com/trentas/ptop/pkg/collector"
)

// #204: a kernel that accounts no block-I/O wait gives the iowait lane no
// source. Its field reads —, the overlay says why, and the per-file panel
// keeps its own reason rather than borrowing iowait's.
func TestIOWaitWithoutDelayAccountingSaysWhy(t *testing.T) {
	set := procOnlySet()
	set.IOWait = nil
	m := modelOnSet(t, set)
	const off = "delay accounting is off (kernel.task_delayacct=0)"
	m.ioWaitOff = off
	m.probes = noEBPFProbes()
	io := m.probes[collector.SubsystemIO]
	io.Detail = "no iowait: " + off
	m.probes[collector.SubsystemIO] = io

	if reason, none := m.noSource(srcIOWait); !none || reason != off {
		t.Errorf("iowait: %q (no source %v), want %q", reason, none, off)
	}
	if !ioFilesUnavailable {
		if reason, none := m.noSource(srcIOFiles); !none || strings.Contains(reason, "iowait") {
			t.Errorf("io files panel: %q (no source %v), want its own reason", reason, none)
		}
	}
	if out := view(m, TabIO); !strings.Contains(out, "I/O wait") || strings.Contains(out, "I/O wait 0.0%") {
		t.Errorf("F5 shows a measured iowait it has no source for:\n%s", out)
	}
}

// The iowait panel gives its own reason when the io probe is not active
// either: the probe's record is the eBPF lane's attach error, which would send
// the operator to the wrong fix.
func TestIOWaitReasonWhenIOIsNotActive(t *testing.T) {
	set := procOnlySet()
	set.IOWait = nil
	m := modelOnSet(t, set)
	const off = "delay accounting is off (kernel.task_delayacct=0)"
	m.ioWaitOff = off
	m.probes = noEBPFProbes()
	m.probes[collector.SubsystemIO] = collector.ProbeStatus{
		Name: collector.SubsystemIO, State: collector.ProbeFailed, Detail: "load io: operation not permitted"}
	if reason, none := m.noSource(srcIOWait); !none || reason != off {
		t.Errorf("iowait with io failed: %q, want %q", reason, off)
	}
	delete(m.probes, collector.SubsystemIO)
	if reason, none := m.noSource(srcIOWait); !none || reason != off {
		t.Errorf("iowait with no io record: %q, want %q", reason, off)
	}
}

// The anomaly states the wait. A slow device, an fsync storm and a network
// filesystem all read the same, so it names none of them.
func TestIOWaitAnomalyClaimsNoCause(t *testing.T) {
	m := modelOnSet(t, procOnlySet())
	m.probes = noEBPFProbes()
	m.IOStats.IOWaitPct = 40
	out := renderIOAnomalies(m, 80, 10)
	if !strings.Contains(out, "I/O wait 40.0%") {
		t.Errorf("anomaly missing:\n%s", out)
	}
	if strings.Contains(out, "saturated") {
		t.Errorf("anomaly claims a saturated disk:\n%s", out)
	}
}
