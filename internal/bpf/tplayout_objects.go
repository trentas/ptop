//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// tracepointObjects is every embedded object with a tracepoint program, and
// the collector it feeds, as --disable spells it. --caps checks their layouts
// (#210). TestTracepointObjectsCoverEveryProgram holds it to the sources.
func tracepointObjects() []tpObject {
	return []tpObject{
		{"cpu", cpuBPFObj},
		{"threads", threadsBPFObj},
		{"offcpu", offcpuBPFObj},
		{"dns", dnsBPFObj},
		{"startup", startupBPFObj},
		{"tlsmeta", tlsMetaBPFObj},
		{"memory", memoryBPFObj},
		{"io", ioBPFObj},
		{"network", networkBPFObj},
		{"db", dbBPFObj},
		{"dbclient", dbClientBPFObj},
		{"syscalls", syscallsBPFObj},
		{"futex", futexBPFObj},
		{"security", securityBPFObj},
		{"lifecycle", procBPFObj},
		{"signals", signalBPFObj},
		{"tls", tlsBPFObj},
		{"node", nodeBPFObj},
		{"node", nodeSyscallBPFObj},
	}
}

// TracepointFormatsAgainstBTFForSelftest grades the format reader against a
// second description of the same kernel. For every event a program reads, it
// compares the fields the format file gives with the kernel's BTF record of
// the event, where the BTF has one under the event's own name (an event
// defined with TRACE_EVENT; one from DEFINE_EVENT is recorded under its
// class's name). It returns the events compared and every field on which the
// two disagree, or that one has and the other does not.
func TracepointFormatsAgainstBTFForSelftest() (compared, mismatches []string, err error) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, nil, fmt.Errorf("load the kernel's BTF: %w", err)
	}
	seen := map[string]bool{}
	for _, o := range tracepointObjects() {
		if len(o.Obj) == 0 {
			continue
		}
		spec, err := parseObject(o.Obj)
		if err != nil {
			return nil, nil, err
		}
		for _, p := range spec.Programs {
			group, event, ok := tracepointEvent(p.SectionName)
			if !ok || seen[group+"/"+event] {
				continue
			}
			seen[group+"/"+event] = true
			var rec *btf.Struct
			if kernel.TypeByName("trace_event_raw_"+event, &rec) != nil {
				continue
			}
			format, err := readTracepointFormat(group, event)
			if errors.Is(err, fs.ErrNotExist) {
				continue // an event this kernel does not have
			}
			if err != nil {
				return nil, nil, err
			}
			compared = append(compared, group+":"+event)
			inBTF := map[string]bool{}
			for _, m := range rec.Members {
				if m.Name == "ent" || m.Name == "__data" {
					continue // the common header, and the dynamic area
				}
				name := strings.TrimPrefix(m.Name, "__data_loc_")
				inBTF[name] = true
				size, err := btf.Sizeof(m.Type)
				if err != nil {
					return nil, nil, fmt.Errorf("%s:%s %s: %w", group, event, m.Name, err)
				}
				f, ok := format[name]
				switch {
				case !ok:
					mismatches = append(mismatches, fmt.Sprintf("%s:%s %s: in the BTF, not in the format", group, event, name))
				case f.Offset != m.Offset.Bytes() || f.Size != uint32(size):
					mismatches = append(mismatches, fmt.Sprintf("%s:%s %s: format %d/%d, BTF %d/%d",
						group, event, name, f.Offset, f.Size, m.Offset.Bytes(), size))
				}
			}
			for name := range format {
				if !inBTF[name] && !strings.HasPrefix(name, "common_") {
					mismatches = append(mismatches, fmt.Sprintf("%s:%s %s: in the format, not in the BTF", group, event, name))
				}
			}
		}
	}
	sort.Strings(compared)
	sort.Strings(mismatches)
	return compared, mismatches, nil
}
