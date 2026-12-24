package kernelmatrix

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func cell(kernel, arch string, rows ...Row) Cell {
	return Cell{Kernel: kernel, Release: kernel + ".1", Arch: arch, Collectors: rows}
}

func active(name string) Row {
	return Row{Collector: name, State: "active", Source: "eBPF", Event: EventSeen}
}

func TestPinsAreWhole(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Kernels() {
		if k.Series == "" || seen[k.Series] || !strings.Contains(k.Image, "@sha256:") {
			t.Errorf("pin %+v: a series once, with its image's digest", k)
		}
		seen[k.Series] = true
	}
	if len(seen) == 0 {
		t.Error("no pinned kernel")
	}
}

// A kernel that did not boot must not leave the table quietly.
func TestMergeWantsEveryCell(t *testing.T) {
	pins := []Kernel{{Series: "5.10"}, {Series: "7.4"}}
	archs := []string{"amd64", "arm64"}
	all := []Cell{cell("7.4", "arm64"), cell("5.10", "arm64"), cell("7.4", "amd64"), cell("5.10", "amd64")}
	m, err := Merge(all, pins, archs)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range m.Cells {
		got = append(got, c.Kernel+c.Arch)
	}
	if s := strings.Join(got, " "); s != "5.10amd64 5.10arm64 7.4amd64 7.4arm64" {
		t.Errorf("order %s", s)
	}
	if _, err := Merge(all[1:], pins, archs); err == nil || !strings.Contains(err.Error(), "7.4 on arm64") {
		t.Errorf("a missing cell: %v", err)
	}
	if _, err := Merge(append(all, cell("9.9", "amd64")), pins, archs); err == nil {
		t.Error("a cell of no pinned kernel was dropped without a word")
	}
}

func TestDiffNamesTheCell(t *testing.T) {
	old := Matrix{[]Cell{cell("6.1", "arm64", active("cpu"), active("io"))}}
	if d := Diff(old, old); d != "" {
		t.Errorf("nothing changed: %q", d)
	}
	broken := Row{Collector: "io", State: "failed", Event: EventNotRun, Detail: "no such tracepoint"}
	d := Diff(old, Matrix{[]Cell{cell("6.1", "arm64", active("cpu"), broken)}})
	if d != "6.1 arm64 io: active -> failed (no such tracepoint)\n" {
		t.Errorf("a broken probe: %q", d)
	}
	missed := active("io")
	missed.Event = EventMissed
	if d := Diff(old, Matrix{[]Cell{cell("6.1", "arm64", active("cpu"), missed)}}); d != "6.1 arm64 io: active -> active, no event\n" {
		t.Errorf("an event that stopped arriving: %q", d)
	}
	path := active("io")
	path.Attach = "perf_uprobe"
	if d := Diff(old, Matrix{[]Cell{cell("6.1", "arm64", active("cpu"), path)}}); d != "6.1 arm64 io: still active, attach \"\" -> \"perf_uprobe\"\n" {
		t.Errorf("another attach path: %q", d)
	}
	if d := Diff(old, Matrix{[]Cell{cell("6.1", "arm64", active("cpu"))}}); d != "6.1 arm64 io: gone, was active\n" {
		t.Errorf("a collector gone: %q", d)
	}
}

func TestNormalizeDropsPids(t *testing.T) {
	if s := Normalize("open /proc/4242/exe: stat pid namespace of 17: needs Linux 5.15"); s != "open /proc/N/exe: stat pid namespace of N: needs Linux 5.15" {
		t.Error(s)
	}
}

// The page is the JSON's, whoever edited either.
func TestCommittedPageIsTheJSONs(t *testing.T) {
	b, err := os.ReadFile("../../docs/kernel-matrix.json")
	if err != nil {
		t.Fatal(err)
	}
	var m Matrix
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if js, _ := m.JSON(); string(js) != string(b) {
		t.Error("docs/kernel-matrix.json is not in the form -merge writes")
	}
	page, err := os.ReadFile("../../docs/kernel-matrix.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(page) != m.Markdown() {
		t.Error("docs/kernel-matrix.md is not what docs/kernel-matrix.json renders to")
	}
}
