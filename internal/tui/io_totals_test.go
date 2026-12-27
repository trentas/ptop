package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

// ioSample is what the /proc collector published against a process that had
// re-read a cached file: gigabytes through read(2), nothing from disk. The
// rates differ from every total, so a row printing a rate cannot pass.
func ioSample(syscalls bool) IOThroughputMsg {
	s := collector.IOThroughputSample{
		ReadBytesPerS:  0,
		WriteBytesPerS: 24 << 20,
		DiskReadBytes:  0,
		DiskWriteBytes: 3 << 30,
		SyscallCounts:  syscalls,
	}
	if syscalls {
		s.ReadOps, s.WriteOps = 31314, 15393
		s.ReadBytes, s.WriteBytes = 4<<30, 2<<30
	}
	return IOThroughputMsg(s)
}

func ioModel(t *testing.T, msg IOThroughputMsg) Model {
	t.Helper()
	m := modelOnSet(t, procOnlySet())
	m.probes = noEBPFProbes()
	next, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 39})
	next, _ = next.(Model).Update(msg)
	return next.(Model)
}

// F5's totals are totals, of the layer each label names. They used to print
// the current disk rate, so this process read "Total read 0B".
func TestIOStatsTotalsAreCumulative(t *testing.T) {
	out := view(ioModel(t, ioSample(true)), TabIO)
	for _, tc := range []struct{ label, want string }{
		{"Total read", "4.0GB"},
		{"Total write", "2.0GB"},
		{"Disk read", "0B"},
		{"Disk write", "3.0GB"},
		{"Read ops", "31314"},
		{"Write ops", "15393"},
	} {
		if line := lineWith(out, tc.label); !strings.Contains(line, tc.want) {
			t.Errorf("F5 %q = %q, want %s", tc.label, line, tc.want)
		}
	}
	if !strings.Contains(out, "DISK THROUGHPUT") {
		t.Error("F5 throughput chart does not say it draws the disk layer")
	}
}

// Every row of the stats panel fits at the size the reference dump is taken
// at. Its height was a flex share, and the last row, I/O wait, was cut.
func TestIOStatsPanelShowsEveryRow(t *testing.T) {
	out := view(ioModel(t, ioSample(true)), TabIO)
	for _, label := range []string{"Total read", "Disk write", "Write ops", "File opens", "I/O wait"} {
		if lineWith(out, label) == "" {
			t.Errorf("F5 at 140x39 has no %q row:\n%s", label, out)
		}
	}
}

// Where the syscall layer is not measured (macOS: libproc has no rchar/syscr),
// its rows read as unmeasured, not 0, and the disk totals still show.
func TestIOSyscallLayerUnmeasured(t *testing.T) {
	m := ioModel(t, ioSample(false))
	out := view(m, TabIO)
	for _, label := range []string{"Total read", "Total write", "Read ops", "Write ops"} {
		if line := lineWith(out, label); !strings.Contains(line, "—") {
			t.Errorf("F5 %q = %q, want unmeasured", label, line)
		}
	}
	if line := lineWith(out, "Disk write"); !strings.Contains(line, "3.0GB") {
		t.Errorf("F5 Disk write = %q, want 3.0GB", line)
	}
	if line := lineWith(view(m, TabOverview), "read ops"); !strings.Contains(line, "read ops —") {
		t.Errorf("F1 read ops = %q, want unmeasured", line)
	}
}

// The overview's rows stay on their own lines. At a 12-column label a rate
// past 999B wrapped onto a third line and pushed the stats row out of the
// panel (the reference dump shows it), and a long-lived process's six-digit
// op counts wrapped the stats row itself.
func TestIOMiniDoesNotWrap(t *testing.T) {
	readH := []float64{1023.9 * (1 << 20)}
	writeH := []float64{24 << 20}
	known := ioKnown{Throughput: true, Syscalls: true, IOWait: true}
	for _, w := range []int{54, 40, 30} {
		io := collector.IOStats{ReadOps: 190434, WriteOps: 93729}
		out := renderIOMini(io, readH, writeH, 1<<30, 1<<30, known, "", w)
		if h := lipgloss.Height(out); h != 3 {
			t.Errorf("w=%d: I/O mini is %d lines, want 3 (two sparklines and the stats row):\n%s", w, h, out)
			continue
		}
		if line := lineWith(out, "write/s"); !strings.Contains(line, "24.0MB") {
			t.Errorf("w=%d: write/s line = %q, want its value on it", w, line)
		}
		if line := lineWith(out, "read ops"); !strings.Contains(line, "190k") {
			t.Errorf("w=%d: stats row = %q, want read ops 190k", w, line)
		}
		for _, l := range strings.Split(out, "\n") {
			if lw := lipgloss.Width(l); lw > w {
				t.Errorf("w=%d: line is %d wide: %q", w, lw, l)
			}
		}
	}
	// At the overview's width at 140 columns every item fits, io-wait included.
	out := renderIOMini(collector.IOStats{ReadOps: 190434, WriteOps: 93729}, readH, writeH, 1<<30, 1<<30, known, "", 54)
	if !strings.Contains(out, "io-wait 0.0%") {
		t.Errorf("io-wait dropped at w=54:\n%s", out)
	}
}
