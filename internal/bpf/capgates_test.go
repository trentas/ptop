package bpf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// fullyPrivileged is the capability set the README now teaches, as measured on
// a host where the reads it enables actually succeed.
func fullyPrivileged() CapStatus {
	return CapStatus{
		HasBPF: true, HasPerfmon: true, HasSysAdmin: true,
		HasSysPtrace: true, HasDACReadSearch: true,
		FileCaps:            true,
		ProcSelfMemReadable: true,
		TracefsPath:         "/sys/kernel/tracing",
		TracefsReadable:     true,
		KernelMajor:         6, KernelMinor: 8,
		UnprivBPFDisabled: 2,
	}
}

// readmeSetcap is what the README taught before #117: enough to load, not
// enough to load everything.
func readmeSetcap() CapStatus {
	s := fullyPrivileged()
	s.HasSysAdmin = false
	s.HasDACReadSearch = false
	// The consequence of the missing CAP_DAC_READ_SEARCH, as the ADR measured
	// it: setcap made the process non-dumpable, so its own /proc/self/mem now
	// belongs to root, and tracefs is 0700 root:root.
	s.ProcSelfMemReadable = false
	return s
}

func outlookFor(t *testing.T, s CapStatus) map[string]CollectorOutlook {
	t.Helper()
	m := map[string]CollectorOutlook{}
	for _, o := range outlook(s, true) {
		m[o.Subsystem] = o
	}
	return m
}

func TestOutlookFullSetRunsEverything(t *testing.T) {
	for _, o := range outlook(fullyPrivileged(), true) {
		if !o.WillRun {
			t.Errorf("%s should run with the full capability set: %s", o.Subsystem, o.Blocker)
		}
	}
}

// The reported shape of #117: the README's setcap loads, and quietly leaves out
// every collector whose programs carry the kernel version — network, with its
// kprobes, AND the uprobe lanes, since SEC("uprobe/…") loads as
// BPF_PROG_TYPE_KPROBE and takes the same /proc/self/mem read. memory was on
// this list until #210 removed its kprobe.
func TestOutlookReadmeSetcapDropsTheVersionStampedCollectors(t *testing.T) {
	got := blockedCollectors(readmeSetcap(), true)
	sort.Strings(got)
	want := []string{"dbclient", "drops", "gopause", "heap", "jvmpause", "network", "node", "resolver", "tls", "tlsverify"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("blocked = %v, want %v", got, want)
	}
	m := outlookFor(t, readmeSetcap())
	for _, name := range want {
		if !strings.Contains(m[name].Blocker, "CAP_DAC_READ_SEARCH") {
			t.Errorf("%s blocker should name CAP_DAC_READ_SEARCH: %q", name, m[name].Blocker)
		}
		if !strings.Contains(m[name].Blocker, "/proc/self/mem") {
			t.Errorf("%s blocker should name the read that failed: %q", name, m[name].Blocker)
		}
	}
	if m["network"].Degraded {
		t.Error("network has no /proc lane; calling it degraded overstates what is left")
	}
	if !m["memory"].WillRun {
		t.Errorf("memory attaches no kprobe since #210; /proc/self/mem should not block it: %s", m["memory"].Blocker)
	}
}

// Verified on 7.0.0: with /proc/self/mem still unreadable, adding CAP_SYS_ADMIN
// buys nothing at all — heap fails at LOAD, before the uprobe PMU is reached.
// Anyone reading only the CAP_SYS_ADMIN half of #117 would grant exactly this
// and see no change, so it is pinned.
func TestOutlookSysAdminAloneRecoversNothing(t *testing.T) {
	s := readmeSetcap()
	s.HasSysAdmin = true
	got := blockedCollectors(s, true)
	sort.Strings(got)
	if want := "dbclient,drops,gopause,heap,jvmpause,network,node,resolver,tls,tlsverify"; strings.Join(got, ",") != want {
		t.Fatalf("blocked = %v, want %v", got, want)
	}
}

// The other half: with the version read restored and only CAP_SYS_ADMIN
// missing, the uprobe PMU is what is left, and only the uprobe lanes go.
func TestOutlookDACAloneLeavesJustTheUprobePMU(t *testing.T) {
	s := readmeSetcap()
	s.HasDACReadSearch, s.ProcSelfMemReadable = true, true
	got := blockedCollectors(s, true)
	sort.Strings(got)
	if want := "gopause,heap,jvmpause,resolver,tls,tlsverify"; strings.Join(got, ",") != want {
		t.Fatalf("blocked = %v, want %v", got, want)
	}
	m := outlookFor(t, s)
	if !strings.Contains(m["heap"].Blocker, "CAP_SYS_ADMIN") {
		t.Errorf("heap blocker should name CAP_SYS_ADMIN: %q", m["heap"].Blocker)
	}
}

// A kernel that takes the uprobe multi link without CAP_SYS_ADMIN (#218), as
// measured, needs no CAP_SYS_ADMIN for any uprobe probe: the four that
// TestOutlookDACAloneLeavesJustTheUprobePMU blocks all run, the gate names
// nothing, and the grant this host is told to make leaves it out.
func TestOutlookUprobeMultiNeedsNoSysAdmin(t *testing.T) {
	s := fullyPrivileged()
	s.HasSysAdmin, s.UprobeMulti = false, true
	if got := blockedCollectors(s, true); len(got) != 0 {
		t.Fatalf("blocked = %v, want none", got)
	}
	for _, g := range s.Gates() {
		if g.Cap == "CAP_SYS_ADMIN" && len(g.Subsystems) != 0 {
			t.Errorf("CAP_SYS_ADMIN gates %v on a kernel that took the multi link", g.Subsystems)
		}
	}
	out := s.CapReport()
	if !strings.Contains(out, RecommendedSetcapUprobeMulti) || strings.Contains(out, RecommendedSetcap) {
		t.Errorf("the report should grant the set without cap_sys_admin:\n%s", out)
	}
	if !strings.Contains(out, "gates nothing here") {
		t.Errorf("the report should say CAP_SYS_ADMIN gates nothing here:\n%s", out)
	}
	if adv := startupAdvisory(s, true, nil); adv != "" {
		t.Errorf("nothing is blocked, so no advisory; got:\n%s", adv)
	}
}

// A kernel that refused the multi link keeps CAP_SYS_ADMIN on every uprobe
// probe, and says why the link did not do instead.
func TestOutlookUprobeMultiRefusedKeepsSysAdmin(t *testing.T) {
	s := fullyPrivileged()
	s.HasSysAdmin = false
	s.UprobeMultiErr = "bpf_link_uprobe_multi not supported (requires >= v6.6)"
	got := blockedCollectors(s, true)
	if want := "gopause,heap,jvmpause,resolver,tls,tlsverify"; strings.Join(got, ",") != want {
		t.Fatalf("blocked = %v, want %v", got, want)
	}
	if b := outlookFor(t, s)["heap"].Blocker; !strings.Contains(b, "CAP_SYS_ADMIN") || !strings.Contains(b, s.UprobeMultiErr) {
		t.Errorf("heap's blocker should name CAP_SYS_ADMIN and why the link did not attach: %q", b)
	}
	for _, g := range s.Gates() {
		if g.Cap == "CAP_SYS_ADMIN" && strings.Join(g.Subsystems, ",") != "gopause,heap,jvmpause,resolver,tls,tlsverify" {
			t.Errorf("CAP_SYS_ADMIN gates %v, want every uprobe probe", g.Subsystems)
		}
	}
	if adv := startupAdvisory(s, true, nil); !strings.Contains(adv, RecommendedSetcap) {
		t.Errorf("the advisory should grant the whole set, cap_sys_admin included:\n%s", adv)
	}
}

// The CPU attribution sampler (#125) attaches through neither of the two
// mechanisms the README's old setcap breaks: SEC("perf_event") loads as
// BPF_PROG_TYPE_PERF_EVENT, so cilium/ebpf does not stamp the kernel version
// into it and never opens /proc/self/mem, and perf_event_open(PERF_TYPE_SOFTWARE)
// resolves no event id, so it never reads tracefs.
//
// That makes it the only axis carrying func/file:line that survives a host
// provisioned the old way — heap, the other one, needs three more capabilities.
// Pinned on its own rather than left to the exact-set assertion above, because
// the reason is the point: adding a tracepoint or a kprobe to cpuprof.bpf.c
// would move it under CAP_DAC_READ_SEARCH and quietly take that property away.
func TestOutlookPerfEventSamplerSurvivesTheOldSetcap(t *testing.T) {
	m := outlookFor(t, readmeSetcap())
	if !m["cpuprof"].WillRun {
		t.Fatalf("cpuprof should run under cap_bpf,cap_perfmon alone: %s", m["cpuprof"].Blocker)
	}
	// The premise: this is the grant under which heap — the other axis with
	// func and file:line — is gone.
	if m["heap"].WillRun {
		t.Fatal("premise broken: heap is supposed to be blocked by this grant")
	}
	for _, c := range ebpfCollectors {
		if c.name != "cpuprof" {
			continue
		}
		if c.how&(attachKprobe|attachUprobe|attachTracepoint) != 0 {
			t.Errorf("cpuprof attaches %s: it no longer escapes the reads the old setcap breaks",
				mechanismString(c.how))
		}
	}
}

func TestOutlookUnreadableTracefsTakesOutEveryTracepointCollector(t *testing.T) {
	s := fullyPrivileged()
	s.TracefsReadable = false // everything else in place, so tracefs is the only fault
	m := outlookFor(t, s)
	for _, c := range ebpfCollectors {
		if c.how&attachTracepoint == 0 || tracepointGaps[c.name] != "" {
			continue
		}
		if m[c.name].WillRun {
			t.Errorf("%s attaches a tracepoint and should be blocked by an unreadable tracefs", c.name)
		}
	}
	// heap is uprobe-only: tracefs is not its problem.
	if !m["heap"].WillRun {
		t.Errorf("heap attaches no tracepoint; tracefs should not block it: %s", m["heap"].Blocker)
	}
	// memory keeps a /proc reader; network does not, and the difference is the
	// whole reason Degraded exists.
	if !m["memory"].Degraded {
		t.Error("memory has a /proc lane and should report as degraded, not gone")
	}
	if m["network"].Degraded {
		t.Error("network has no /proc lane; calling it degraded overstates what is left")
	}
}

// Not mounted and not readable are different problems with different fixes.
func TestOutlookDistinguishesUnmountedTracefs(t *testing.T) {
	s := fullyPrivileged()
	s.TracefsReadable, s.TracefsPath = false, ""
	m := outlookFor(t, s)
	if !strings.Contains(m["syscalls"].Blocker, "not mounted") {
		t.Errorf("blocker should say tracefs is not mounted: %q", m["syscalls"].Blocker)
	}
	if strings.Contains(m["syscalls"].Blocker, "CAP_DAC_READ_SEARCH") {
		t.Errorf("an unmounted tracefs is not a capability problem: %q", m["syscalls"].Blocker)
	}
}

func TestOutlookRootRunsEverything(t *testing.T) {
	s := CapStatus{
		IsRoot: true, ProcSelfMemReadable: true,
		TracefsPath: "/sys/kernel/tracing", TracefsReadable: true,
		KernelMajor: 6, KernelMinor: 8,
	}
	if blocked := blockedCollectors(s, true); len(blocked) != 0 {
		t.Errorf("root should run every collector, blocked: %v", blocked)
	}
}

func TestOutlookNoEBPFInBinary(t *testing.T) {
	m := map[string]CollectorOutlook{}
	for _, o := range outlook(fullyPrivileged(), false) {
		m[o.Subsystem] = o
	}
	if m["cpu"].WillRun {
		t.Error("a build with no eBPF programs runs no eBPF collector")
	}
	if !strings.Contains(m["cpu"].Blocker, "-tags=ebpf") {
		t.Errorf("blocker should name the build tag: %q", m["cpu"].Blocker)
	}
}

func TestStartupAdvisory(t *testing.T) {
	adv := startupAdvisory(readmeSetcap(), true, nil)
	for _, want := range []string{"heap", "network", "CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH", "--caps", RecommendedSetcap} {
		if !strings.Contains(adv, want) {
			t.Errorf("advisory does not mention %q:\n%s", want, adv)
		}
	}
	// The point of saying it at all: a dropped axis reads as a quiet target.
	if !strings.Contains(adv, "zeros") {
		t.Errorf("advisory should say what a dropped collector looks like downstream:\n%s", adv)
	}
}

// A capability that only blocks something the operator already switched off is
// not a gap; saying so every run is how a warning stops being read.
func TestStartupAdvisorySkipsWhatWasNotAskedFor(t *testing.T) {
	adv := startupAdvisory(readmeSetcap(), true, map[string]bool{"tls": true})
	if strings.Contains(adv, "tls,") || strings.Contains(adv, "tls will") {
		t.Errorf("tls was not opted into; the advisory should not list it:\n%s", adv)
	}
	if !strings.Contains(adv, "heap") {
		t.Errorf("heap was still asked for and is still blocked:\n%s", adv)
	}

	// With every uprobe lane switched off, CAP_SYS_ADMIN gates nothing anyone
	// wanted and drops out of the message entirely.
	adv = startupAdvisory(readmeSetcap(), true, map[string]bool{"tls": true, "heap": true, "gopause": true, "jvmpause": true, "resolver": true, "tlsverify": true})
	if strings.Contains(adv, "CAP_SYS_ADMIN") {
		t.Errorf("CAP_SYS_ADMIN no longer gates anything requested:\n%s", adv)
	}
	if !strings.Contains(adv, "CAP_DAC_READ_SEARCH") {
		t.Errorf("network is still blocked by it:\n%s", adv)
	}

	adv = startupAdvisory(readmeSetcap(), true,
		map[string]bool{"tls": true, "heap": true, "gopause": true, "jvmpause": true, "resolver": true, "tlsverify": true, "network": true, "drops": true, "dbclient": true, "node": true})
	if adv != "" {
		t.Errorf("nothing requested is blocked; advisory should be empty:\n%s", adv)
	}
}

func TestStartupAdvisorySilentWhenNothingIsLost(t *testing.T) {
	if adv := startupAdvisory(fullyPrivileged(), true, nil); adv != "" {
		t.Errorf("nothing is blocked, advisory should be empty:\n%s", adv)
	}
	// A binary with no eBPF, or a process that cannot load any, already gets a
	// louder message; repeating it per collector is noise.
	if adv := startupAdvisory(fullyPrivileged(), false, nil); adv != "" {
		t.Errorf("no-eBPF build should not get a capability advisory:\n%s", adv)
	}
	if adv := startupAdvisory(CapStatus{KernelMajor: 6}, true, nil); adv != "" {
		t.Errorf("a process that cannot load BPF at all should not get this advisory:\n%s", adv)
	}
}

func TestCapReportNamesEveryGateAndTheFullGrant(t *testing.T) {
	out := readmeSetcap().CapReport()
	for _, want := range []string{
		"CAP_BPF", "CAP_PERFMON", "CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE",
		"/proc/self/mem", "tracefs", RecommendedSetcap,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not mention %q:\n%s", want, out)
		}
	}
	// The non-obvious one has to be spelled out, not merely listed.
	if !strings.Contains(out, "non-dumpable") {
		t.Errorf("report should explain why setcap itself breaks /proc/self:\n%s", out)
	}
	if !strings.Contains(out, "root") || !strings.Contains(out, "deliberately") {
		t.Errorf("report should warn what CAP_SYS_ADMIN amounts to:\n%s", out)
	}
}

func TestGatesHeldFollowsRoot(t *testing.T) {
	for _, g := range (CapStatus{IsRoot: true}).Gates() {
		if !g.Held {
			t.Errorf("root holds %s", g.Cap)
		}
	}
	for _, g := range (CapStatus{}).Gates() {
		if g.Held {
			t.Errorf("an unprivileged process holds no %s", g.Cap)
		}
	}
}

// Every non-fatal gate must name the collectors it gates, and every gate must
// carry a mechanism: "permission denied" is exactly the message #117 is about.
func TestGatesCarryScopeAndMechanism(t *testing.T) {
	known := map[string]bool{}
	for _, c := range ebpfCollectors {
		known[c.name] = true
	}
	for _, g := range fullyPrivileged().Gates() {
		if g.Why == "" {
			t.Errorf("%s has no mechanism", g.Cap)
		}
		if g.Token == "" || !strings.Contains(RecommendedSetcap, g.Token) {
			t.Errorf("%s token %q is not in RecommendedSetcap", g.Cap, g.Token)
		}
		if g.Fatal {
			if len(g.Subsystems) != 0 {
				t.Errorf("%s gates everything; listing subsystems understates it", g.Cap)
			}
			continue
		}
		if len(g.Subsystems) == 0 {
			t.Errorf("%s is not fatal but names no subsystem it gates", g.Cap)
		}
		for _, name := range g.Subsystems {
			if !known[name] {
				t.Errorf("%s gates unknown subsystem %q", g.Cap, name)
			}
		}
	}
}

var secRE = regexp.MustCompile(`SEC\("(kprobe|kretprobe|uprobe|uretprobe|tracepoint|tp_btf|fentry|fexit|perf_event|iter)`)

// programToCollector maps a BPF object to the subsystem name --disable uses.
// Two objects feed heap: the libc allocator lane and the Go one.
var programToCollector = map[string]string{
	"cpu.bpf.c": "cpu", "cpuprof.bpf.c": "cpuprof",
	"threads.bpf.c": "threads", "offcpu.bpf.c": "offcpu", "dns.bpf.c": "dns", "drops.bpf.c": "drops", "dbclient.bpf.c": "dbclient", "resolver.bpf.c": "resolver", "startup.bpf.c": "startup", "tlsmeta.bpf.c": "tlsmeta", "tlsverify.bpf.c": "tlsverify", "memory.bpf.c": "memory",
	"io.bpf.c": "io", "network.bpf.c": "network", "syscalls.bpf.c": "syscalls",
	"futex.bpf.c": "futex", "security.bpf.c": "security", "proc.bpf.c": "lifecycle",
	"signal.bpf.c": "signals", "heap.bpf.c": "heap", "goalloc.bpf.c": "heap",
	"tls.bpf.c": "tls", "gopause.bpf.c": "gopause", "jvmpause.bpf.c": "jvmpause",
	"waits.bpf.c": "waits", "node.bpf.c": "node", "nodedns.bpf.c": "node", "nodesyscall.bpf.c": "node", "nodedisk.bpf.c": "node", "nodedrop.bpf.c": "node", "noderunq.bpf.c": "node", "nodestall.bpf.c": "node", "nodeblock.bpf.c": "node", "nodecred.bpf.c": "node", "inotify.bpf.c": "node", "unlinked.bpf.c": "node",
	// The heap probe's trap cost, calibrated in a process of its own (#154, #379).
	"calib.bpf.c": "heap",
}

// The gate table is only as good as its claim about how each collector
// attaches, and that claim lives in the C. Read it back rather than trusting
// the comment: a new SEC("kprobe/...") in an existing program silently moves
// that collector under CAP_DAC_READ_SEARCH, and nothing else would notice.
func TestEBPFCollectorsMatchPrograms(t *testing.T) {
	files, err := filepath.Glob("programs/*.bpf.c")
	if err != nil || len(files) == 0 {
		t.Fatalf("no BPF programs found: %v", err)
	}
	fromSource := map[string]attachMechanism{}
	for _, f := range files {
		base := filepath.Base(f)
		name, ok := programToCollector[base]
		if !ok {
			t.Errorf("%s maps to no collector — add it to programToCollector and to ebpfCollectors", base)
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, m := range secRE.FindAllStringSubmatch(string(src), -1) {
			switch m[1] {
			case "tracepoint":
				fromSource[name] |= attachTracepoint
			case "kprobe", "kretprobe":
				fromSource[name] |= attachKprobe
			case "uprobe", "uretprobe":
				fromSource[name] |= attachUprobe
			case "perf_event":
				fromSource[name] |= attachPerfEvent
			case "iter":
				fromSource[name] |= attachIter
			case "tp_btf", "fentry", "fexit":
				fromSource[name] |= attachRawTP
			}
		}
	}
	// A collector that starts another probe's tracer attaches what that
	// tracer does, though its own object does not say so: waits reads when
	// each wait began from the threads probe's tid_state (#244).
	for name, rides := range map[string]string{"waits": "threads"} {
		if _, ok := fromSource[name]; ok {
			fromSource[name] |= fromSource[rides]
		}
	}
	inTable := map[string]attachMechanism{}
	for _, c := range ebpfCollectors {
		if _, dup := inTable[c.name]; dup {
			t.Errorf("%s listed twice in ebpfCollectors", c.name)
		}
		inTable[c.name] = c.how
	}
	for name, how := range fromSource {
		if inTable[name] != how {
			t.Errorf("%s attaches %s in the C but %s in ebpfCollectors",
				name, mechanismString(how), mechanismString(inTable[name]))
		}
	}
	for name := range inTable {
		if _, ok := fromSource[name]; !ok {
			t.Errorf("ebpfCollectors lists %s, but no BPF program attaches for it", name)
		}
	}
}

func mechanismString(m attachMechanism) string {
	var parts []string
	if m&attachTracepoint != 0 {
		parts = append(parts, "tracepoint")
	}
	if m&attachKprobe != 0 {
		parts = append(parts, "kprobe")
	}
	if m&attachUprobe != 0 {
		parts = append(parts, "uprobe")
	}
	if m&attachPerfEvent != 0 {
		parts = append(parts, "perf_event")
	}
	if m&attachIter != 0 {
		parts = append(parts, "iter")
	}
	if m&attachRawTP != 0 {
		parts = append(parts, "tp_btf")
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, "+")
}

// The attach points (#210) reach the outlook: a point a collector needs and
// the kernel refuses blocks it; one it can do without, or a kprobe, makes it
// partial. --caps says both before any target exists.
func TestOutlookWithAttachPoints(t *testing.T) {
	reset := AttachVerdict{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_send_reset",
		Refused: "this kernel has no such event"}
	retrans := AttachVerdict{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_retransmit_skb",
		Has: map[string]bool{"err": true}}
	sendmsg := AttachVerdict{Collector: "network", Kind: AttachKindKprobe, Name: "tcp_sendmsg",
		Lane: netKprobeLaneName, Required: true, Gaps: []string{inliningGap}}

	s := fullyPrivileged()
	s.AttachPoints = &AttachOutlook{Verdicts: []AttachVerdict{reset, retrans, sendmsg}}
	m := outlookFor(t, s)
	if o := m["network"]; !o.WillRun || len(o.Partial) != 1 || !strings.Contains(o.Partial[0], "tcp:tcp_send_reset not attached") {
		t.Fatalf("an error event missing makes network partial, not blocked: %+v", o)
	}
	if o := m["syscalls"]; !o.WillRun || len(o.Partial) != 0 {
		t.Errorf("syscalls hooks no checked point: %+v", o)
	}

	// The kprobe lane in use: every kprobe is a gap, and a refused one blocks.
	s.AttachPoints.NetKprobeLane = true
	if o := outlookFor(t, s)["network"]; !o.WillRun || len(o.Partial) != 2 {
		t.Fatalf("on the kprobe lane: %+v", o)
	}
	report := capReport(s, true)
	for _, want := range []string{"network      will run, PARTIAL", "tcp_sendmsg: " + inliningGap,
		"attach points on this kernel", "REFUSED — this kernel has no such event", "(its prototype has err)"} {
		if !strings.Contains(report, want) {
			t.Errorf("--caps does not say %q:\n%s", want, report)
		}
	}
	s.AttachPoints.Verdicts[2].Refused = "argument 3 (msg) is struct msghdr *, and the program reads it as an integer"
	if o := outlookFor(t, s)["network"]; o.WillRun || !strings.Contains(o.Blocker, "kprobe tcp_sendmsg refused: argument 3") {
		t.Fatalf("a refused byte-lane kprobe blocks network: %+v", o)
	}

	// Unchecked, the outlook is what it was: no partial, nothing printed.
	s.AttachPoints = nil
	if o := outlookFor(t, s)["network"]; !o.WillRun || o.Partial != nil {
		t.Errorf("unchecked: %+v", o)
	}
	if strings.Contains(capReport(s, true), "attach points") {
		t.Error("an unchecked kernel printed an attach-point section")
	}
}

// --caps=json is the preflight's contract: the fields it reads are pinned.
func TestCapJSON(t *testing.T) {
	s := fullyPrivileged()
	s.KernelMajor, s.KernelMinor = 6, 1
	s.AttachPoints = &AttachOutlook{NetKprobeLane: true, Verdicts: []AttachVerdict{
		{Collector: "network", Kind: AttachKindRawTP, Group: "tcp", Name: "tcp_send_reset"},
		{Collector: "network", Kind: AttachKindKprobe, Name: "tcp_cleanup_rbuf", Lane: netKprobeLaneName, Required: true,
			Clones: []string{"tcp_cleanup_rbuf.isra.0"},
			Gaps:   []string{"callers of tcp_cleanup_rbuf.isra.0 never reach it", inliningGap}},
	}}
	raw, err := capJSONFor(s, true)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Kernel     string `json:"kernel"`
		Collectors []struct {
			Name    string   `json:"name"`
			WillRun bool     `json:"will_run"`
			Partial bool     `json:"partial"`
			Gaps    []string `json:"gaps"`
		} `json:"collectors"`
		AttachPoints []struct {
			Point   string   `json:"point"`
			Kind    string   `json:"kind"`
			Used    bool     `json:"used"`
			Verdict string   `json:"verdict"`
			Clones  []string `json:"clones"`
		} `json:"attach_points"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if got.Kernel != "6.1" {
		t.Errorf("kernel = %q", got.Kernel)
	}
	var net bool
	for _, c := range got.Collectors {
		if c.Name == "network" {
			net = true
			if !c.WillRun || !c.Partial || len(c.Gaps) != 2 {
				t.Errorf("network = %+v, want will run, partial, two gaps", c)
			}
		} else if c.Partial {
			t.Errorf("%s is partial with no checked point", c.Name)
		}
	}
	if !net || len(got.AttachPoints) != 2 {
		t.Fatalf("network %v, attach points %v", net, got.AttachPoints)
	}
	if p := got.AttachPoints[0]; p.Point != "tcp:tcp_send_reset" || p.Kind != "tp_btf" || !p.Used || p.Verdict != "whole" {
		t.Errorf("event = %+v", p)
	}
	if p := got.AttachPoints[1]; p.Verdict != "partial" || !p.Used || len(p.Clones) != 1 {
		t.Errorf("kprobe = %+v", p)
	}
}

// The tls probe's tracepoint only finds the socket of a connection whose fd it
// never saw set (#297): without tracefs the probe runs, and says what it misses.
func TestOutlookTLSRunsWithoutTracefs(t *testing.T) {
	s := readmeSetcap()
	s.HasSysAdmin, s.ProcSelfMemReadable, s.TracefsReadable = true, true, false
	for _, o := range outlook(s, true) {
		switch o.Subsystem {
		case "tls":
			if !o.WillRun || len(o.Partial) != 1 || !strings.Contains(o.Partial[0], "SSL_set_fd") {
				t.Errorf("tls without tracefs: %+v, want it running with the socket gap", o)
			}
		case "syscalls":
			if o.WillRun {
				t.Error("syscalls runs without tracefs")
			}
		}
	}
}
