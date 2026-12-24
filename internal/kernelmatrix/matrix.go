// Package kernelmatrix is the committed record of what each collector does on
// each kernel (#219): the cells cmd/kernelmatrix measures in a VM, the table
// they render to, and the comparison that keeps docs/kernel-matrix.json the
// thing the job produced.
package kernelmatrix

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Event is whether the planted event reached the bus.
const (
	EventSeen   = "seen"
	EventMissed = "missed"  // running, and the planted event did not arrive
	EventNotRun = "not_run" // the probe is not running: there was nothing to read
)

// Row is one collector on one kernel: the state its Set reported, as it goes
// on the wire, and whether a planted event was read.
type Row struct {
	Collector string `json:"collector"`
	State     string `json:"state"`
	Source    string `json:"source,omitempty"`
	Attach    string `json:"attach,omitempty"`
	Event     string `json:"event"`
	Detail    string `json:"detail,omitempty"`
}

// Cell is one kernel on one architecture.
type Cell struct {
	Kernel     string `json:"kernel"`  // the series: "6.1"
	Release    string `json:"release"` // uname -r
	Arch       string `json:"arch"`
	Collectors []Row  `json:"collectors"`
}

// Matrix is every cell, in the order of the pinned kernels.
type Matrix struct {
	Cells []Cell `json:"cells"`
}

// Kernel is one pinned kernel image.
type Kernel struct {
	Series string `json:"series"`
	// Image is a tag of ghcr.io/cilium/ci-kernels, with its digest.
	Image string `json:"image"`
	// Notes say why, where a cell cannot: written by hand, and rendered.
	Notes []string `json:"notes,omitempty"`
}

var pidRE = regexp.MustCompile(`(/proc/|\bpid (?:namespace of )?)\d+`)

// Normalize takes out of a detail what changes between two runs of one
// kernel: the target's pid.
func Normalize(detail string) string {
	return pidRE.ReplaceAllString(detail, "${1}N")
}

// Merge orders cells by the pins, then by architecture. A pinned kernel with
// no cell, or a cell of no pinned kernel, is an error: a kernel whose VM did
// not boot must not vanish from the table.
func Merge(cells []Cell, pins []Kernel, archs []string) (Matrix, error) {
	var m Matrix
	left := slices.Clone(cells)
	for _, p := range pins {
		for _, a := range archs {
			i := slices.IndexFunc(left, func(c Cell) bool { return c.Kernel == p.Series && c.Arch == a })
			if i < 0 {
				return m, fmt.Errorf("no cell for kernel %s on %s", p.Series, a)
			}
			m.Cells = append(m.Cells, left[i])
			left = slices.Delete(left, i, i+1)
		}
	}
	if len(left) > 0 {
		return m, fmt.Errorf("a cell for kernel %s on %s, which is not pinned", left[0].Kernel, left[0].Arch)
	}
	return m, nil
}

// JSON is the committed form.
func (m Matrix) JSON() ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	err := e.Encode(m)
	return b.Bytes(), err
}

// verdict is a row in one word, for the table and the delta.
func (r Row) verdict() string {
	v := r.State
	if r.Source != "" && r.Source != "eBPF" {
		v += " (" + r.Source + ")"
	}
	if r.Event == EventMissed {
		v += ", no event"
	}
	return v
}

// Diff is what changed from old to new, a line per change, "" when nothing.
func Diff(old, new Matrix) string {
	type key struct{ kernel, arch, collector string }
	index := func(m Matrix) (map[key]Row, map[key]string, []key) {
		rows, rel, order := map[key]Row{}, map[key]string{}, []key{}
		for _, c := range m.Cells {
			rel[key{c.Kernel, c.Arch, ""}] = c.Release
			for _, r := range c.Collectors {
				k := key{c.Kernel, c.Arch, r.Collector}
				rows[k] = r
				order = append(order, k)
			}
		}
		return rows, rel, order
	}
	a, ra, oa := index(old)
	b, rb, ob := index(new)
	var out strings.Builder
	for _, k := range ob {
		was, ok := a[k]
		now := b[k]
		at := fmt.Sprintf("%s %s %s", k.kernel, k.arch, k.collector)
		switch {
		case !ok:
			fmt.Fprintf(&out, "%s: new, %s\n", at, now.verdict())
		case was.verdict() != now.verdict():
			fmt.Fprintf(&out, "%s: %s -> %s", at, was.verdict(), now.verdict())
			if now.Detail != "" {
				fmt.Fprintf(&out, " (%s)", now.Detail)
			}
			out.WriteByte('\n')
		case was != now:
			fmt.Fprintf(&out, "%s: still %s", at, now.verdict())
			for _, f := range [][3]string{{"attach", was.Attach, now.Attach}, {"detail", was.Detail, now.Detail}, {"event", was.Event, now.Event}} {
				if f[1] != f[2] {
					fmt.Fprintf(&out, ", %s %q -> %q", f[0], f[1], f[2])
				}
			}
			out.WriteByte('\n')
		}
	}
	for _, k := range oa {
		if _, ok := b[k]; !ok {
			fmt.Fprintf(&out, "%s %s %s: gone, was %s\n", k.kernel, k.arch, k.collector, a[k].verdict())
		}
	}
	for _, c := range new.Cells {
		k := key{c.Kernel, c.Arch, ""}
		if was, ok := ra[k]; ok && was != rb[k] {
			fmt.Fprintf(&out, "%s %s: release %s -> %s\n", c.Kernel, c.Arch, was, rb[k])
		}
	}
	return out.String()
}
