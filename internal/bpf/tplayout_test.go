package bpf

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

// sched_process_fork's format on 6.8, before 6.16 made its comms __data_loc,
// as tracefs prints it. child_pid is at 44.
const forkFormat68 = `name: sched_process_fork
ID: 315
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:char parent_comm[16];	offset:8;	size:16;	signed:0;
	field:pid_t parent_pid;	offset:24;	size:4;	signed:1;
	field:char child_comm[16];	offset:28;	size:16;	signed:0;
	field:pid_t child_pid;	offset:44;	size:4;	signed:1;

print fmt: "comm=%s pid=%d child_comm=%s child_pid=%d", REC->parent_comm, REC->parent_pid, REC->child_comm, REC->child_pid
`

// The same event on 7.3: child_pid at 20.
const forkFormat73 = `name: sched_process_fork
ID: 330
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:__data_loc char[] parent_comm;	offset:8;	size:4;	signed:0;
	field:pid_t parent_pid;	offset:12;	size:4;	signed:1;
	field:__data_loc char[] child_comm;	offset:16;	size:4;	signed:0;
	field:pid_t child_pid;	offset:20;	size:4;	signed:1;

print fmt: "comm=%s pid=%d child_comm=%s child_pid=%d", __get_str(parent_comm), REC->parent_pid, __get_str(child_comm), REC->child_pid
`

func mustParse(t *testing.T, text string) map[string]tpField {
	t.Helper()
	f, err := parseTracepointFormat(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseTracepointFormat(t *testing.T) {
	f := mustParse(t, forkFormat73)
	want := map[string]tpField{
		"common_type": {0, 2}, "common_flags": {2, 1}, "common_preempt_count": {3, 1}, "common_pid": {4, 4},
		"parent_comm": {8, 4}, "parent_pid": {12, 4}, "child_comm": {16, 4}, "child_pid": {20, 4},
	}
	if len(f) != len(want) {
		t.Fatalf("%d fields, want %d: %v", len(f), len(want), f)
	}
	for name, w := range want {
		if f[name] != w {
			t.Errorf("%s = %+v, want %+v", name, f[name], w)
		}
	}
	if got := mustParse(t, forkFormat68)["child_pid"]; got != (tpField{44, 4}) {
		t.Errorf("6.8 child_pid = %+v, want offset 44", got)
	}
	arr := mustParse(t, "format:\n\tfield:unsigned long args[6];\toffset:16;\tsize:48;\tsigned:0;\n"+
		"\tfield:const void * skaddr;\toffset:8;\tsize:8;\tsigned:0;\n")
	if arr["args"] != (tpField{16, 48}) || arr["skaddr"] != (tpField{8, 8}) {
		t.Errorf("an array and a pointer: %v", arr)
	}

	// A line that cannot be read is an error, never a field left out: one
	// left out would refuse a program that reads it, for no reason.
	for _, bad := range []string{
		"format:\n\tfield:int pid;\toffset:x;\tsize:4;\tsigned:1;\n",
		"format:\n\tfield:int pid;\tsize:4;\tsigned:1;\n",
		"name: nothing\nformat:\n",
	} {
		if _, err := parseTracepointFormat(strings.NewReader(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

var (
	cInt  = &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	cU64  = &btf.Int{Name: "unsigned long long", Size: 8}
	cChar = &btf.Int{Name: "char", Size: 1, Encoding: btf.Char}
)

func member(name string, typ btf.Type, off uint32) btf.Member {
	return btf.Member{Name: name, Type: typ, Offset: btf.Bits(off * 8)}
}

// forkArgs is the fork program's context as it was before it read through
// CO-RE: the 7.x layout, fixed.
var forkArgs = &btf.Struct{Name: "sched_process_fork_args", Size: 24, Members: []btf.Member{
	member("_pad", cU64, 0),
	member("parent_comm", &btf.Int{Name: "unsigned int", Size: 4}, 8),
	member("parent_pid", cInt, 12),
	member("child_comm", &btf.Int{Name: "unsigned int", Size: 4}, 16),
	member("child_pid", cInt, 20),
}}

// The bug the check exists for: the fork program, laid out for 6.16, read
// child_pid at 20 on every kernel, where before 6.16 that is the middle of the
// parent's comm.
func TestCheckLayoutRefusesTheForkProgramBefore616(t *testing.T) {
	if why := checkLayout(forkArgs, mustParse(t, forkFormat73)); why != "" {
		t.Fatalf("7.3's layout refused: %s", why)
	}
	why := checkLayout(forkArgs, mustParse(t, forkFormat68))
	for _, want := range []string{
		"the program reads parent_comm at offset 8 (4 bytes), and this kernel has it at offset 8 (16 bytes)",
		"the program reads child_pid at offset 20 (4 bytes), and this kernel has it at offset 44 (4 bytes)",
	} {
		if !strings.Contains(why, want) {
			t.Errorf("6.8's layout: %q\nwant it to say %q", why, want)
		}
	}
}

func TestCheckLayoutNames(t *testing.T) {
	fields := map[string]tpField{"common_type": {0, 2}, "sig": {8, 4}, "errno": {12, 4}, "code": {16, 4}}
	s := &btf.Struct{Name: "signal_deliver_args", Members: []btf.Member{
		member("_pad", cU64, 0), // the common header: padding, not checked
		member("sig", cInt, 8),
		member("errno_", cInt, 12), // the kernel's errno, a macro in C
		member("code", cInt, 16),
		member("_pad2", cInt, 20), // padding past the kernel's fields
	}}
	if why := checkLayout(s, fields); why != "" {
		t.Errorf("refused: %s", why)
	}
	s.Members = append(s.Members, member("sa_handler", cU64, 24))
	if why := checkLayout(s, fields); !strings.Contains(why, "the program reads sa_handler at offset 24, and this kernel's record has no sa_handler") {
		t.Errorf("a field the kernel lacks: %q", why)
	}
	arr := &btf.Struct{Name: "x", Members: []btf.Member{member("comm", &btf.Array{Type: cChar, Nelems: 16}, 8)}}
	if why := checkLayout(arr, map[string]tpField{"comm": {8, 16}}); why != "" {
		t.Errorf("char[16] against 16 bytes: %s", why)
	}
}

func progFor(section string, ctx btf.Type) *ebpf.ProgramSpec {
	fn := &btf.Func{Name: "prog", Type: &btf.FuncProto{Return: cInt,
		Params: []btf.FuncParam{{Name: "ctx", Type: ctx}}}}
	return &ebpf.ProgramSpec{Name: "prog", SectionName: section,
		Instructions: asm.Instructions{btf.WithFuncMetadata(asm.Return(), fn)}}
}

func TestCheckTracepointProgram(t *testing.T) {
	formats := func(group, event string) (map[string]tpField, error) {
		if group == "sched" && event == "sched_process_fork" {
			return parseTracepointFormat(strings.NewReader(forkFormat68))
		}
		return nil, fs.ErrNotExist
	}
	if _, ok := checkTracepointProgram(progFor("kprobe/tcp_sendmsg", &btf.Pointer{Target: forkArgs}), formats); ok {
		t.Error("a kprobe was checked as a tracepoint")
	}
	c, ok := checkTracepointProgram(progFor("tracepoint/sched/sched_process_fork", &btf.Pointer{Target: forkArgs}), formats)
	if !ok || c.Group != "sched" || c.Event != "sched_process_fork" || !strings.Contains(c.Refused, "offset 44") {
		t.Errorf("fixed layout on 6.8: %+v", c)
	}
	// Read through CO-RE: relocated by the loader, so not compared with the
	// format, which would refuse it on every kernel but one.
	relocated := &btf.Struct{Name: "trace_event_raw_sched_process_fork___ptop", Members: []btf.Member{member("child_pid", cInt, 0)}}
	c, _ = checkTracepointProgram(progFor("tracepoint/sched/sched_process_fork", &btf.Pointer{Target: relocated}), formats)
	if !c.Relocated || c.Refused != "" || c.Err != nil {
		t.Errorf("CO-RE layout: %+v", c)
	}
	// No format: nothing checked, and the attach says what is wrong.
	c, _ = checkTracepointProgram(progFor("tp/sock/sock_send_length", &btf.Pointer{Target: forkArgs}), formats)
	if c.Refused != "" || !errors.Is(c.Err, fs.ErrNotExist) {
		t.Errorf("an event with no format: %+v", c)
	}
	// A context the check cannot read refuses the program: it cannot be
	// known to read the right bytes.
	c, _ = checkTracepointProgram(progFor("tracepoint/sched/sched_process_fork", &btf.Pointer{Target: &btf.Void{}}), formats)
	if !strings.Contains(c.Refused, "not a pointer to a struct") {
		t.Errorf("a void * context: %+v", c)
	}
}

func TestTracepointEvent(t *testing.T) {
	for sec, want := range map[string]string{
		"tracepoint/sched/sched_switch": "sched sched_switch",
		"tp/raw_syscalls/sys_enter":     "raw_syscalls sys_enter",
		"tp_btf/tcp_send_reset":         "",
		"tracepoint/sched":              "",
		"kprobe/tcp_sendmsg":            "",
	} {
		g, e, ok := tracepointEvent(sec)
		got := ""
		if ok {
			got = g + " " + e
		}
		if got != want {
			t.Errorf("%s: %q, want %q", sec, got, want)
		}
	}
}

// fakeTracefs points the format reader at a directory, with a clean cache.
func fakeTracefs(t *testing.T, formats map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "events"), 0o755); err != nil {
		t.Fatal(err)
	}
	for ev, text := range formats {
		dir := filepath.Join(root, "events", ev)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "format"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := tracefsCandidates
	tracefsCandidates = []string{filepath.Join(root, "absent"), root}
	tpFormats.Lock()
	tpFormats.cache, tpFormats.mislaid = nil, nil
	tpFormats.Unlock()
	t.Cleanup(func() {
		tracefsCandidates = old
		tpFormats.Lock()
		tpFormats.cache, tpFormats.mislaid = nil, nil
		tpFormats.Unlock()
	})
	return root
}

func TestReadTracepointFormat(t *testing.T) {
	root := fakeTracefs(t, map[string]string{"sched/sched_process_fork": forkFormat73})
	f, err := readTracepointFormat("sched", "sched_process_fork")
	if err != nil || f["child_pid"] != (tpField{20, 4}) {
		t.Fatalf("%v, %v", f, err)
	}
	// Read once: a format cannot change while the kernel runs.
	if err := os.WriteFile(filepath.Join(root, "events/sched/sched_process_fork/format"), []byte(forkFormat68), 0o644); err != nil {
		t.Fatal(err)
	}
	if f, _ := readTracepointFormat("sched", "sched_process_fork"); f["child_pid"].Offset != 20 {
		t.Errorf("read again: %v", f["child_pid"])
	}

	// The selftest's plant moves one field, keeps its size, and comes out.
	restore := MislayTracepointForSelftest("sched", "sched_process_fork", "child_pid", 24)
	f, _ = readTracepointFormat("sched", "sched_process_fork")
	if f["child_pid"] != (tpField{24, 4}) || f["parent_pid"] != (tpField{12, 4}) {
		t.Errorf("mislaid: %v", f)
	}
	restore()
	if f, _ := readTracepointFormat("sched", "sched_process_fork"); f["child_pid"].Offset != 20 {
		t.Errorf("restored: %v", f["child_pid"])
	}

	// An event tracefs does not list is one the kernel does not have.
	if _, err := readTracepointFormat("sock", "sock_send_length"); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, errTracefsNotMounted) {
		t.Errorf("an absent event: %v", err)
	}
	tracefsCandidates = []string{filepath.Join(root, "absent")}
	if _, err := readTracepointFormat("sched", "sched_switch"); !errors.Is(err, errTracefsNotMounted) {
		t.Errorf("no tracefs: %v", err)
	}
}

// The tracepoint rows of --caps: a required event refused blocks its
// collector, an optional one is a gap, a lane's moves the network probe to
// its kprobes, and an absent optional event is not used and not a gap.
func TestAttachOutlookTracepoints(t *testing.T) {
	a := &AttachOutlook{Verdicts: []AttachVerdict{
		{Collector: "cpu", Kind: AttachKindTracepoint, Group: "sched", Name: "sched_switch", Required: true,
			Refused: "the program reads prev_pid at offset 24 (4 bytes), and this kernel has it at offset 28 (4 bytes)"},
		{Collector: "threads", Kind: AttachKindTracepoint, Group: "sched", Name: "sched_wakeup", Required: true},
		{Collector: "lifecycle", Kind: AttachKindTracepoint, Group: "oom", Name: "mark_victim",
			Refused: "the program reads pid at offset 8, and this kernel's record has no pid"},
		{Collector: "lifecycle", Kind: AttachKindTracepoint, Group: "sched", Name: "sched_process_fork", Relocated: true},
		{Collector: "security", Kind: AttachKindTracepoint, Group: "avc", Name: "selinux_audited", Absent: true},
		{Collector: "network", Kind: AttachKindTracepoint, Group: "sock", Name: "sock_send_length", Lane: netTracepointLaneName,
			Refused: "the program reads ret at offset 20 (4 bytes), and this kernel has it at offset 24 (4 bytes)"},
	}, NetKprobeLane: true}

	if blocker, _ := a.coverage("cpu"); !strings.Contains(blocker, "tracepoint sched:sched_switch refused: the program reads prev_pid at offset 24") {
		t.Errorf("cpu: blocker %q", blocker)
	}
	if blocker, gaps := a.coverage("threads"); blocker != "" || len(gaps) != 0 {
		t.Errorf("threads: %q %v", blocker, gaps)
	}
	if blocker, gaps := a.coverage("lifecycle"); blocker != "" || len(gaps) != 1 || !strings.HasPrefix(gaps[0], "oom:mark_victim not attached: ") {
		t.Errorf("lifecycle: %q %v", blocker, gaps)
	}
	if blocker, gaps := a.coverage("security"); blocker != "" || len(gaps) != 0 {
		t.Errorf("security, without SELinux: %q %v", blocker, gaps)
	}
	if blocker, gaps := a.coverage("network"); blocker != "" || len(gaps) != 1 || !strings.Contains(gaps[0], "sock:sock_send_length not attached") {
		t.Errorf("network: %q %v", blocker, gaps)
	}

	text := attachPointReport(a)
	for _, want := range []string{
		"tracepoint sched:sched_switch",
		"REFUSED — the program reads prev_pid at offset 24",
		"sched:sched_process_fork     lifecycle",
		"read through the kernel's BTF (CO-RE)",
		"avc:selinux_audited",
		"not used here (this kernel has no such event)",
		"1 event: every field the programs read is where this kernel has it",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text has no %q:\n%s", want, text)
		}
	}
	a.TracepointsErr = "tracefs could not be read: permission denied"
	if text := attachPointReport(a); !strings.Contains(text, "tracepoint layouts not checked — tracefs could not be read") {
		t.Errorf("tracefs unreadable:\n%s", text)
	}

	raw, err := capJSONFor(CapStatus{AttachPoints: a}, true)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		AttachPoints []struct {
			Kind, Point, Verdict string
			Used, Required       bool
			Relocated, Absent    bool
		} `json:"attach_points"`
		TracepointLayoutsError string `json:"tracepoint_layouts_error"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.TracepointLayoutsError == "" {
		t.Error("tracepoint_layouts_error is missing")
	}
	got := map[string]string{}
	for _, p := range doc.AttachPoints {
		if p.Kind != "tracepoint" {
			t.Errorf("%s: kind %q", p.Point, p.Kind)
		}
		got[p.Point] = p.Verdict
		switch p.Point {
		case "sched:sched_process_fork":
			if !p.Relocated {
				t.Error("fork: not relocated")
			}
		case "avc:selinux_audited":
			if !p.Absent || p.Used {
				t.Errorf("selinux: absent %v used %v", p.Absent, p.Used)
			}
		case "sock:sock_send_length":
			if !p.Used {
				t.Error("a refused lane tracepoint must be used, so its refusal is read")
			}
		}
	}
	for point, verdict := range map[string]string{
		"sched:sched_switch": "refused", "sched:sched_wakeup": "whole", "oom:mark_victim": "refused",
		"sched:sched_process_fork": "whole", "sock:sock_send_length": "refused",
	} {
		if got[point] != verdict {
			t.Errorf("%s: verdict %q, want %q", point, got[point], verdict)
		}
	}
}

// Every loader parses its object through loadCollectionSpec, so no tracepoint
// program loads without its layout checked. A loader that parses its own
// would load one unchecked, and nothing else would notice.
func TestObjectsAreLoadedThroughTheLayoutCheck(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	direct := regexp.MustCompile(`ebpf\.LoadCollectionSpec(FromReader)?\(`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "tplayout.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if loc := direct.FindIndex(src); loc != nil {
			line := 1 + strings.Count(string(src[:loc[0]]), "\n")
			t.Errorf("%s:%d parses an object itself: use loadCollectionSpec", f, line)
		}
	}
}
