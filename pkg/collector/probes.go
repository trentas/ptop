package collector

import (
	"sort"
	"strings"
	"sync"
)

// What became of each collector, and why that has to leave the process.
//
// Sources (set.go) already records where a subsystem's data came from, but it
// says "" for every subsystem that produced none — and there are three unrelated
// reasons for that: the operator switched the probe off, the probe was asked for
// and failed to attach, or the platform has no such source at all. They call for
// opposite reactions. A disabled probe is a knob someone can turn back on; a
// failed one is a broken deployment; only the target genuinely not doing the
// thing is a finding.
//
// A consumer reading the event stream cannot tell them apart, because all three
// look the same on the wire: a category that never appears. That is what
// ProbeStatus exists to say out loud, and why it is reported in the subscription
// handshake next to the scope (#112) — a probe set is as much a part of what was
// observed as the pid or the cgroup is.

// ProbeState is the outcome of one collector for one target.
type ProbeState string

const (
	// ProbeActive: attached, and producing events.
	ProbeActive ProbeState = "active"
	// ProbePartial: attached, and producing events, with evidence that some of
	// what it counts never reaches it (#210). Detail names each gap: an
	// attach point that did not attach, a kprobe whose function has compiler
	// clones, a kprobe at all, since no host can prove a call site was not
	// inlined into its caller. Its numbers are real and may be short. A
	// consumer must not compare them with an active probe's as the same
	// population.
	ProbePartial ProbeState = "partial"
	// ProbeDisabled: not asked for — --disable named it, --no-ebpf turned off
	// the lane it needs, or it is opt-in and was not opted into.
	ProbeDisabled ProbeState = "disabled"
	// ProbeFailed: asked for and could not attach. The target is instrumented
	// less than requested, and after the fact only this says so.
	ProbeFailed ProbeState = "failed"
	// ProbeUnsupported: cannot exist here — this build embeds no eBPF, the
	// platform has no such source, or the scope structurally excludes it.
	ProbeUnsupported ProbeState = "unsupported"
)

// Running reports whether the probe is attached and producing events, all of
// its subject or part (#210).
func (s ProbeState) Running() bool { return s == ProbeActive || s == ProbePartial }

// ProbeStatus is one subsystem's outcome, as reported to consumers.
type ProbeStatus struct {
	// Name is the subsystem, spelled as --disable accepts it (see disable.go),
	// so a status names the flag that would change it.
	Name  string
	State ProbeState
	// Source is where a running probe's numbers come from ("eBPF", SourceProc);
	// empty otherwise. The same subsystem read through a different source is not
	// the same measurement.
	Source string
	// Detail is why a probe that is not running is not: the attach error, or
	// the flag that switched it off. On a PARTIAL probe it names the gaps first
	// (#210). On a running probe it carries any caveat — what the probe attached
	// and still could not see (#140) — and is empty when there is none. Prose,
	// not a key.
	Detail string
	// Attach is how an ACTIVE uprobe probe's uprobes reached the kernel (#218):
	// bpf.UprobeAttachMulti, needing no CAP_SYS_ADMIN, or bpf.UprobeAttachPerf,
	// needing it. Empty for a probe with no uprobe. Not part of the comparison
	// key, unlike Source: both paths end in the same trap.
	Attach string
}

// probeLog accumulates one ProbeStatus per subsystem as NewSet walks them.
//
// Recording is inline rather than derived at the end because the interesting
// part — the attach error — exists only at the moment of the failure. Deriving
// the set afterwards from which collectors are nil would recover the states and
// throw away every reason.
type probeLog struct {
	mu sync.Mutex // a probe can change state mid-capture (#154)
	m  map[string]ProbeStatus
}

// set records st unless the probe is already running. A subsystem with a /proc
// fallback is walked twice — eBPF first, then /proc — so the eBPF failure must
// not overwrite the fallback that succeeded, nor the reverse. Running is the
// answer whenever any lane produced data.
func (l *probeLog) set(st ProbeStatus) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[string]ProbeStatus)
	}
	if prev, ok := l.m[st.Name]; ok && prev.State.Running() {
		return
	}
	l.m[st.Name] = st
}

func (l *probeLog) active(name, source string) {
	l.set(ProbeStatus{Name: name, State: ProbeActive, Source: source})
}

// transition records a change of state after startup, overriding a running
// probe: the one way a probe stops running (#154).
func (l *probeLog) transition(st ProbeStatus) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[string]ProbeStatus)
	}
	l.m[st.Name] = st
}

// caveat qualifies a probe already recorded as running. It does not go
// through set, which refuses to touch a running status: the caveat belongs to
// the very lane that succeeded. A probe that is not running is left alone —
// its Detail already says why. A second caveat is added to the first: io's
// lanes each have one (#204).
func (l *probeLog) caveat(name, note string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.m[name]; ok && st.State.Running() {
		if st.Detail != "" {
			note = st.Detail + "; " + note
		}
		st.Detail = note
		l.m[name] = st
	}
}

// partial marks a probe recorded as ACTIVE as PARTIAL (#210), its gaps ahead
// of any caveat in Detail. A probe that is not active is left alone: one that
// is not running has no coverage to qualify.
func (l *probeLog) partial(name string, gaps []string) {
	if len(gaps) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.m[name]
	if !ok || st.State != ProbeActive {
		return
	}
	detail := strings.Join(gaps, "; ")
	if st.Detail != "" {
		detail += "; " + st.Detail
	}
	st.State, st.Detail = ProbePartial, detail
	l.m[name] = st
}

// attach records how a running probe's uprobes attached (#218).
func (l *probeLog) attach(name, mode string) {
	if mode == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.m[name]; ok && st.State.Running() {
		st.Attach = mode
		l.m[name] = st
	}
}

// note adds to the detail of a probe that is not running: why its other lanes
// did not run either. With no record yet, the probe failed for that reason.
func (l *probeLog) note(name, note string) {
	if note == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[string]ProbeStatus)
	}
	st, ok := l.m[name]
	switch {
	case !ok:
		st = ProbeStatus{Name: name, State: ProbeFailed, Detail: note}
	case st.State.Running():
		return
	case st.Detail != "":
		st.Detail += "; " + note
	default:
		st.Detail = note
	}
	l.m[name] = st
}

// get returns a probe's current status.
func (l *probeLog) get(name string) (ProbeStatus, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.m[name]
	return st, ok
}

func (l *probeLog) disabled(name, why string) {
	l.set(ProbeStatus{Name: name, State: ProbeDisabled, Detail: why})
}

func (l *probeLog) unsupported(name, why string) {
	l.set(ProbeStatus{Name: name, State: ProbeUnsupported, Detail: why})
}

// failed records an attach failure — or, on a build with no eBPF programs
// embedded, the honest answer that this binary never had the probe to begin
// with. Calling that a failure would report a broken deployment on every bare
// build; it is the same distinction warnEBPFFailure makes before warning.
func (l *probeLog) failed(name string, err error, ebpfAvailable bool) {
	if !ebpfAvailable {
		l.unsupported(name, "this ptop build embeds no eBPF programs (build with -tags=ebpf)")
		return
	}
	l.set(ProbeStatus{Name: name, State: ProbeFailed, Detail: err.Error()})
}

// statuses returns every recorded subsystem, sorted by name so two captures of
// the same configuration report byte-identical probe sets.
func (l *probeLog) statuses() []ProbeStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) == 0 {
		return nil
	}
	out := make([]ProbeStatus, 0, len(l.m))
	for _, st := range l.m {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ebpfOnlySubsystems have no /proc lane at all: --no-ebpf does not degrade them,
// it removes them. They are listed here rather than inferred so degraded mode
// can report them as disabled without walking collectors it never constructs.
//
// io is deliberately absent. Its per-file view is eBPF-only, but iowait% and
// throughput come from /proc and publish under the same category, so degraded
// mode still produces io events — reporting it disabled would be the same lie
// this file exists to stop telling.
var ebpfOnlySubsystems = []string{
	SubsystemCPUProf, SubsystemSyscalls, SubsystemNetwork, SubsystemFutex,
	SubsystemHeap, SubsystemSignals, SubsystemLifecycle, SubsystemSecurity,
	SubsystemTLS, SubsystemGoPause, SubsystemJVMPause, SubsystemOffCPU, SubsystemWaits,
	SubsystemResolver, SubsystemStartup, SubsystemDrops, SubsystemDBClient, SubsystemDB,
}

// cgroupUnsupported names the subsystems a cgroup subtree structurally cannot
// have, with the reason (see Set.startCgroup, which documents each one). They
// are reported rather than omitted: a consumer must be able to tell "this scope
// cannot observe heap" from "heap was switched off", because only the second is
// something an operator can change.
var cgroupUnsupported = map[string]string{
	SubsystemMemory:    "cgroup scope: RSS comes from /proc/<pid>/statm and a subtree has no single pid",
	SubsystemThreads:   "cgroup scope: thread enumeration comes from /proc/<pid>/task and a subtree has no single pid",
	SubsystemOffCPU:    "cgroup scope: it rides the threads probe, and sites are resolved against one process's memory map",
	SubsystemWaits:     "cgroup scope: it reads one process's threads, registers and memory",
	SubsystemHeap:      "cgroup scope: the allocator uprobe attaches into one process's mapped libc",
	SubsystemTLS:       "cgroup scope: the libssl uprobe attaches into one process's mapped libssl",
	SubsystemSignals:   "cgroup scope: the signal probe filters on a global pid of its own",
	SubsystemLifecycle: "cgroup scope: the exec-lineage probe filters on a global pid of its own",
	SubsystemModules:   "cgroup scope: it reads one process's mappings",
	SubsystemFD:        "cgroup scope: fd enumeration comes from /proc/<pid>/fd and a subtree has no single pid",
	// Not merely unresolved — WRONG. Sites are folded by function, resolved
	// against one process's memory map, so across a subtree the same address
	// names a different function in every process and folding them would
	// produce a confident lie rather than a gap (#125).
	SubsystemCPUProf:   "cgroup scope: sample sites are folded per function against one process's memory map",
	SubsystemGoPause:   "cgroup scope: the pause uprobes attach into one process's Go runtime",
	SubsystemJVMPause:  "cgroup scope: the pause uprobes attach into one process's libjvm.so",
	SubsystemTLSVerify: "cgroup scope: the tlsverify uprobes attach into one process's libssl or Go program",
	SubsystemResolver:  "cgroup scope: the resolver uprobes attach into one process's libc or Go program",
	SubsystemStartup:   "cgroup scope: " + startupNeedsCommand,
}

// startupNeedsCommand is why only a command has a start (#243).
const startupNeedsCommand = "a start is followed from its first exec, which only a command ptop runs has: ptop -- <command>"

// treeUnsupported is cgroupUnsupported for a command's tree (#226): the same
// per-process probes are out, for the same reasons, but the lifecycle probe
// and the startup probe run, since a tree has a root whose exec they see.
func treeUnsupported() map[string]string {
	out := make(map[string]string, len(cgroupUnsupported))
	for name, why := range cgroupUnsupported {
		if name == SubsystemLifecycle || name == SubsystemStartup {
			continue
		}
		out[name] = "tree scope" + strings.TrimPrefix(why, "cgroup scope")
	}
	return out
}

// filterSubsystems are the probes behind the shared target filter, pid_is_target()
// in target.bpf.h: every eBPF probe but signals and lifecycle, which filter on a
// global pid of their own. The filter check fails them together (#199).
var filterSubsystems = []string{
	SubsystemCPU, SubsystemCPUProf, SubsystemThreads, SubsystemOffCPU, SubsystemWaits, SubsystemMemory, SubsystemHeap,
	SubsystemSyscalls, SubsystemIO, SubsystemNetwork, SubsystemFutex, SubsystemSecurity,
	SubsystemTLS, SubsystemGoPause, SubsystemJVMPause, SubsystemDNS, SubsystemTLSMeta,
	SubsystemTLSVerify, SubsystemResolver, SubsystemStartup, SubsystemDrops, SubsystemDBClient, SubsystemDB,
}

// FilterSubsystems returns the probes behind the shared target filter, the ones
// the filter check fails together (#199).
func FilterSubsystems() []string { return append([]string(nil), filterSubsystems...) }

// cgroupSubsystems are the ones startCgroup can run — the subtree-capable set,
// everything not in cgroupUnsupported.
var cgroupSubsystems = []string{
	SubsystemCPU, SubsystemSyscalls, SubsystemIO,
	SubsystemNetwork, SubsystemFutex, SubsystemSecurity, SubsystemDNS, SubsystemTLSMeta, SubsystemDrops, SubsystemDBClient, SubsystemDB,
}
