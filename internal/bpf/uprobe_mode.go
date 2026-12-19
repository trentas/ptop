package bpf

// How a tracer's uprobes attached (#218), as ProbeStatus.Attach reports it.
// Both paths end in the same uprobe trap, so a probe's numbers do not depend on
// which one it took; what does is the capability it needed.
const (
	// UprobeAttachMulti: every site on a BPF_TRACE_UPROBE_MULTI link, which
	// needs no CAP_SYS_ADMIN.
	UprobeAttachMulti = "uprobe_multi"
	// UprobeAttachPerf: every site through the perf_uprobe PMU in
	// perf_event_open(2), which needs CAP_SYS_ADMIN.
	UprobeAttachPerf = "perf_uprobe"
	// UprobeAttachMixed: some sites each way. The kernel refused the multi link
	// for a site after taking it for an earlier one.
	UprobeAttachMixed = "uprobe_multi+perf_uprobe"
)

func uprobeAttachMode(multi, perf bool) string {
	switch {
	case multi && perf:
		return UprobeAttachMixed
	case multi:
		return UprobeAttachMulti
	case perf:
		return UprobeAttachPerf
	}
	return ""
}
