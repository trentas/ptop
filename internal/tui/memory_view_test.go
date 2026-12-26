package tui

import (
	"strings"
	"testing"

	"github.com/trentas/ptop/pkg/collector"
)

// #205: the Memory panel's rows are named for what they measure. The mockup's
// "Heap" was the data segment's virtual size (6908 MB beside 682 MB of RSS on
// the dev host) and its "Allocs/s" the page-fault rate.
func TestMemoryPanelNamesWhatItMeasures(t *testing.T) {
	s := collector.MemStats{
		RSSBytes: 682 << 20, AnonBytes: 600 << 20, AnonKnown: true,
		DataBytes: 6908 << 20, DataKnown: true, PageFaults: 1234, FaultsPerS: 56,
		HeapBytes: 6908 << 20, AllocsPerS: 56,
	}
	out := ansiRe.ReplaceAllString(renderMemMini(s, collector.HeapStats{}, nil, true, "", 40, 4), "")
	for _, want := range []string{"RSS anon", "600 MB", "Faults/s", "56"} {
		if !strings.Contains(out, want) {
			t.Errorf("panel lacks %q:\n%s", want, out)
		}
	}
	for _, gone := range []string{"Heap", "Allocs/s", "6908"} {
		if strings.Contains(out, gone) {
			t.Errorf("panel still shows %q:\n%s", gone, out)
		}
	}

	// macOS reads no anonymous memory: the row says so instead of 0 MB.
	s.AnonBytes, s.AnonKnown = 0, false
	out = ansiRe.ReplaceAllString(renderMemMini(s, collector.HeapStats{}, nil, true, "", 40, 4), "")
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "RSS anon") && !strings.Contains(line, "—") {
			t.Errorf("an unread anon RSS renders as a value: %q", line)
		}
	}
}
