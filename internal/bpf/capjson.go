package bpf

import (
	"encoding/json"
	"fmt"
	"runtime"
)

// CapJSON is the --caps inventory as JSON (`ptop --caps=json`), for a
// preflight script that has to decide before a capture (#210). The text form
// is for a person; this one is the contract, and its fields only grow.
func (s CapStatus) CapJSON() ([]byte, error) { return capJSONFor(s, Available) }

func capJSONFor(s CapStatus, ebpfEmbedded bool) ([]byte, error) {
	out := capsJSON{
		OS:                runtime.GOOS,
		EBPFInBinary:      ebpfEmbedded,
		Privilege:         privilegeLabel(s),
		RecommendedSetcap: s.recommendedSetcap(),
		Reads: readsJSON{
			ProcSelfMem:  s.ProcSelfMemReadable,
			TracefsPath:  s.TracefsPath,
			Tracefs:      s.TracefsReadable,
			NonDumpable:  s.NonDumpable,
			FileCaps:     s.FileCaps,
			UprobeMulti:  s.UprobeMulti,
			UprobeMultiE: s.UprobeMultiErr,
		},
	}
	if s.KernelMajor != 0 {
		out.Kernel = fmt.Sprintf("%d.%d", s.KernelMajor, s.KernelMinor)
	}
	for _, g := range s.Gates() {
		out.Capabilities = append(out.Capabilities, capJSON{
			Cap: g.Cap, Held: g.Held, Fatal: g.Fatal, Subsystems: g.Subsystems,
			Why: g.Why, Conditional: g.Conditional,
		})
	}
	for _, o := range outlook(s, ebpfEmbedded) {
		out.Collectors = append(out.Collectors, collectorJSON{
			Name: o.Subsystem, WillRun: o.WillRun, Degraded: o.Degraded,
			Partial: o.WillRun && len(o.Partial) > 0, Blocker: o.Blocker, Gaps: o.Partial,
		})
	}
	if a := s.AttachPoints; a != nil {
		out.AttachPointsError = a.Err
		out.TracepointLayoutsError = a.TracepointsErr
		for _, v := range a.Verdicts {
			p := attachPointJSON{
				Collector: v.Collector, Kind: string(v.Kind), Point: v.Point(), Used: a.Used(v),
				Lane: v.Lane, Required: v.Required, Refused: v.Refused, Gaps: v.Gaps, Clones: v.Clones,
				Relocated: v.Relocated, Absent: v.Absent,
			}
			switch {
			case v.Refused != "":
				p.Verdict = "refused"
			case v.Partial():
				p.Verdict = "partial"
			default:
				p.Verdict = "whole"
			}
			out.AttachPoints = append(out.AttachPoints, p)
		}
	}
	return json.MarshalIndent(out, "", "  ")
}

type capsJSON struct {
	OS           string `json:"os"`
	Kernel       string `json:"kernel,omitempty"`
	EBPFInBinary bool   `json:"ebpf_in_binary"`
	Privilege    string `json:"privilege"`
	// Capabilities are the gates, as the text's "capabilities" section.
	Capabilities []capJSON `json:"capabilities"`
	Reads        readsJSON `json:"reads"`
	// Collectors are the outlook: will_run, degraded (a /proc lane is left),
	// partial (#210: it will run and cannot see every call it counts here),
	// with the blocker or the gaps.
	Collectors []collectorJSON `json:"collectors"`
	// AttachPoints are the kernel functions and events ptop hooks, checked
	// against this kernel. Absent when they were not checked;
	// attach_points_error says why when they could not be.
	AttachPoints      []attachPointJSON `json:"attach_points,omitempty"`
	AttachPointsError string            `json:"attach_points_error,omitempty"`
	// TracepointLayoutsError is why no tracepoint's layout was checked:
	// tracefs could not be read. The kprobe and tp_btf points still were.
	TracepointLayoutsError string `json:"tracepoint_layouts_error,omitempty"`
	RecommendedSetcap      string `json:"recommended_setcap"`
}

type capJSON struct {
	Cap         string   `json:"cap"`
	Held        bool     `json:"held"`
	Fatal       bool     `json:"fatal"`
	Subsystems  []string `json:"subsystems,omitempty"`
	Why         string   `json:"why"`
	Conditional string   `json:"conditional,omitempty"`
}

type readsJSON struct {
	ProcSelfMem  bool   `json:"proc_self_mem_readable"`
	TracefsPath  string `json:"tracefs_path,omitempty"`
	Tracefs      bool   `json:"tracefs_readable"`
	NonDumpable  bool   `json:"non_dumpable"`
	FileCaps     bool   `json:"file_caps"`
	UprobeMulti  bool   `json:"uprobe_multi"`
	UprobeMultiE string `json:"uprobe_multi_error,omitempty"`
}

type collectorJSON struct {
	Name     string   `json:"name"`
	WillRun  bool     `json:"will_run"`
	Degraded bool     `json:"degraded"`
	Partial  bool     `json:"partial"`
	Blocker  string   `json:"blocker,omitempty"`
	Gaps     []string `json:"gaps,omitempty"`
}

type attachPointJSON struct {
	Collector string `json:"collector"`
	Kind      string `json:"kind"` // "kprobe" | "tp_btf" | "tracepoint"
	Point     string `json:"point"`
	// Used: this kernel would attach it. Network's kprobes stand in for
	// tracepoints a kernel before 6.4 lacks.
	Used     bool   `json:"used"`
	Lane     string `json:"lane,omitempty"`
	Required bool   `json:"required"`
	// Verdict is "whole" (a tracepoint that attaches), "partial" (it attaches
	// and some calls never reach it) or "refused" (it will not be attached).
	Verdict string   `json:"verdict"`
	Refused string   `json:"refused,omitempty"`
	Gaps    []string `json:"gaps,omitempty"`
	Clones  []string `json:"clones,omitempty"`
	// Relocated: a tracepoint whose program reads the record through the
	// kernel's BTF (CO-RE), checked against the BTF instead of the format.
	Relocated bool `json:"relocated,omitempty"`
	// Absent: a tracepoint this kernel does not have, which its probe runs
	// without. Not used, and not refused.
	Absent bool `json:"absent,omitempty"`
}
