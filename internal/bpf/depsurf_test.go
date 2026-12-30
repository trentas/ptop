//go:build linux && ebpf

package bpf

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// The attach-point and tracepoint-layout checks (#210) judge the kernel they
// run on, and every host here runs one kernel. DepSurf (Zhong et al., EuroSys
// '25) describes 25 kernel builds; testdata/depsurf keeps, for the amd64
// builds of 5.8 and later, the records of every event and function ptop's
// programs hook (`make depsurf` fetches them). This test rebuilds each of
// those kernels as the checks see one, and runs --caps's own judgement over
// it: the BTF prototypes, the kallsyms names, the tracepoint formats.
//
// The verdicts are pinned in testdata/depsurf/verdicts.txt, so a change to a
// program, to the checks or to the pin shows in review as a change of verdict
// on a named kernel. `go test -tags ebpf -run DepSurf ./internal/bpf -update`
// rewrites the file.
//
// The dataset also knows what no host keeps: from DWARF, whether a function
// was inlined at any of its call sites. The runtime counts every kprobe a gap
// for that reason; the verdicts file says, kernel by kernel, whether it was.

var updateDepSurf = flag.Bool("update", false, "rewrite testdata/depsurf/verdicts.txt from this run")

const depsurfDir = "testdata/depsurf"

type dsType struct {
	Kind    string     `json:"kind"`
	Name    string     `json:"name"`
	Type    *dsType    `json:"type"`
	NrElems uint32     `json:"nr_elems"`
	Params  []dsParam  `json:"params"`
	RetType *dsType    `json:"ret_type"`
	Members []dsMember `json:"members"`
	Size    uint32     `json:"size"`
}

type dsParam struct {
	Name string  `json:"name"`
	Type *dsType `json:"type"`
}

type dsMember struct {
	Name       string  `json:"name"`
	BitsOffset uint32  `json:"bits_offset"`
	Type       *dsType `json:"type"`
}

type dsTracepoint struct {
	ClassName  string `json:"class_name"`
	EventName  string `json:"event_name"`
	StructName string `json:"struct_name"`
	Func       dsType `json:"func"`
	Struct     dsType `json:"struct"`
}

type dsFuncGroup struct {
	Name          string `json:"name"`
	CollisionType string `json:"collision_type"`
	InlineType    string `json:"inline_type"`
	Funcs         []struct {
		Name         string   `json:"name"`
		CallerInline []string `json:"caller_inline"`
	} `json:"funcs"`
	Symbols []struct {
		Name string `json:"name"`
		Bind string `json:"bind"`
	} `json:"symbols"`
}

type dsImage struct {
	Image       string         `json:"image"`
	Tracepoints []dsTracepoint `json:"tracepoints"`
	Funcs       []dsType       `json:"funcs"`
	FuncGroups  []dsFuncGroup  `json:"func_groups"`
	Ints        []dsType       `json:"ints"`
}

type dsManifest struct {
	Dataset   string   `json:"dataset"`
	Commit    string   `json:"commit"`
	Images    []string `json:"images"`
	Events    []string `json:"events"`
	Functions []string `json:"functions"`
}

// dsConv turns the dataset's type records into BTF types. The dataset names a
// typedef without its definition, so a typedef resolves through this host's
// BTF: the ones a record carries (pid_t, size_t, __u16, …) are the C ABI's,
// the same on every 64-bit kernel. One this host lacks fails the test.
type dsConv struct {
	ints map[string]uint32
	host *btf.Spec
}

func (c dsConv) typ(t *dsType) (btf.Type, error) {
	if t == nil {
		return &btf.Void{}, nil
	}
	switch t.Kind {
	case "VOID":
		return &btf.Void{}, nil
	case "INT":
		size, ok := c.ints[t.Name]
		if !ok {
			return nil, fmt.Errorf("int %q has no size in the image's records", t.Name)
		}
		return &btf.Int{Name: t.Name, Size: size}, nil
	case "PTR":
		target, err := c.typ(t.Type)
		if err != nil {
			return nil, err
		}
		return &btf.Pointer{Target: target}, nil
	case "CONST", "VOLATILE":
		inner, err := c.typ(t.Type)
		if err != nil {
			return nil, err
		}
		if t.Kind == "CONST" {
			return &btf.Const{Type: inner}, nil
		}
		return &btf.Volatile{Type: inner}, nil
	case "STRUCT":
		return &btf.Struct{Name: t.Name}, nil // named only: no record describes its members here
	case "UNION":
		return &btf.Union{Name: t.Name}, nil
	case "ENUM":
		return &btf.Enum{Name: t.Name, Size: 4}, nil // as every one a program reads
	case "ARRAY":
		elem, err := c.typ(t.Type)
		if err != nil {
			return nil, err
		}
		return &btf.Array{Index: &btf.Int{Name: "int", Size: 4}, Type: elem, Nelems: t.NrElems}, nil
	case "TYPEDEF":
		td, err := hostTypedef(c.host, t.Name)
		if err != nil {
			return nil, err
		}
		switch u := btf.UnderlyingType(td).(type) {
		case *btf.Int:
			return &btf.Typedef{Name: t.Name, Type: &btf.Int{Name: u.Name, Size: u.Size, Encoding: u.Encoding}}, nil
		case *btf.Enum:
			return &btf.Typedef{Name: t.Name, Type: &btf.Enum{Name: u.Name, Size: u.Size}}, nil
		case *btf.Pointer:
			return &btf.Typedef{Name: t.Name, Type: &btf.Pointer{Target: &btf.Void{}}}, nil
		case *btf.Struct:
			return &btf.Typedef{Name: t.Name, Type: &btf.Struct{Name: u.Name, Size: u.Size}}, nil
		default:
			return nil, fmt.Errorf("typedef %q is a %T on this host", t.Name, u)
		}
	case "FUNC_PROTO":
		fp := &btf.FuncProto{}
		ret, err := c.typ(t.RetType)
		if err != nil {
			return nil, err
		}
		fp.Return = ret
		for _, p := range t.Params {
			pt, err := c.typ(p.Type)
			if err != nil {
				return nil, fmt.Errorf("parameter %s: %w", p.Name, err)
			}
			fp.Params = append(fp.Params, btf.FuncParam{Name: p.Name, Type: pt})
		}
		return fp, nil
	}
	return nil, fmt.Errorf("type kind %q", t.Kind)
}

// hostTypedef is the host's typedef of that name. A kernel's BTF can hold
// several (7.3.8 has two size_t); they serve only while they are one size.
func hostTypedef(host *btf.Spec, name string) (*btf.Typedef, error) {
	types, err := host.AnyTypesByName(name)
	if err != nil {
		return nil, fmt.Errorf("typedef %q: not in this host's BTF either (%v)", name, err)
	}
	var found *btf.Typedef
	var size int
	for _, t := range types {
		td, ok := t.(*btf.Typedef)
		if !ok {
			continue
		}
		n, err := btf.Sizeof(td)
		if err != nil {
			return nil, fmt.Errorf("typedef %q: %v", name, err)
		}
		if found != nil && n != size {
			return nil, fmt.Errorf("typedef %q: %d and %d bytes in this host's BTF", name, size, n)
		}
		if found == nil {
			found, size = td, n
		}
	}
	if found == nil {
		return nil, fmt.Errorf("typedef %q: not in this host's BTF either", name)
	}
	return found, nil
}

// recordName is a record member's name as the format file spells it: BTF
// calls a __data_loc field __data_loc_<name>.
func recordName(member string) string { return strings.TrimPrefix(member, "__data_loc_") }

// depsurfKernel is one image as the checks see a kernel: its BTF, its
// kallsyms, its tracepoint formats.
type depsurfKernel struct {
	view    kernelView
	formats map[string]map[string]tpField // by event
	groups  map[string]dsFuncGroup
}

func loadDepSurfKernel(t *testing.T, img string, host *btf.Spec) depsurfKernel {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(depsurfDir, img+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var d dsImage
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("%s: %v", img, err)
	}
	c := dsConv{ints: map[string]uint32{}, host: host}
	for _, i := range d.Ints {
		c.ints[i.Name] = i.Size
	}
	var types []btf.Type
	for _, f := range d.Funcs {
		proto, err := c.typ(f.Type)
		if err != nil {
			t.Fatalf("%s: function %s: %v", img, f.Name, err)
		}
		types = append(types, &btf.Func{Name: f.Name, Type: proto, Linkage: btf.GlobalFunc})
	}
	k := depsurfKernel{formats: map[string]map[string]tpField{}, groups: map[string]dsFuncGroup{}}
	seenStruct := map[string]bool{}
	for _, tp := range d.Tracepoints {
		// An event is declared with its prototype, btf_trace_<event>: a
		// pointer to a function of void *__data and the event's arguments,
		// which are the dataset's trace_event_raw_event_<class>'s.
		proto, err := c.typ(tp.Func.Type)
		if err != nil {
			t.Fatalf("%s: event %s: %v", img, tp.EventName, err)
		}
		types = append(types, &btf.Typedef{Name: "btf_trace_" + tp.EventName, Type: &btf.Pointer{Target: proto}})

		rec := &btf.Struct{Name: tp.StructName, Size: tp.Struct.Size}
		fields := map[string]tpField{}
		for _, m := range tp.Struct.Members {
			mt, err := c.typ(m.Type)
			if err != nil {
				t.Fatalf("%s: %s.%s: %v", img, tp.StructName, m.Name, err)
			}
			rec.Members = append(rec.Members, btf.Member{Name: m.Name, Type: mt, Offset: btf.Bits(m.BitsOffset)})
			if m.Name == "ent" || m.Name == "__data" {
				continue // the common header, and the dynamic area
			}
			size, err := btf.Sizeof(mt)
			if err != nil {
				t.Fatalf("%s: %s.%s: %v", img, tp.StructName, m.Name, err)
			}
			fields[recordName(m.Name)] = tpField{Offset: m.BitsOffset / 8, Size: uint32(size)}
		}
		k.formats[tp.EventName] = fields
		if !seenStruct[tp.StructName] {
			seenStruct[tp.StructName] = true
			types = append(types, rec)
		}
	}
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatalf("%s: %v", img, err)
	}
	spec, err := b.Spec()
	if err != nil {
		t.Fatalf("%s: %v", img, err)
	}

	// kallsyms, as the image's symbol table lists the functions asked for:
	// the plain symbol, its .cold part, any clone.
	var listing strings.Builder
	want := map[string]bool{}
	for _, g := range d.FuncGroups {
		k.groups[g.Name] = g
		for _, s := range g.Symbols {
			kind := "T"
			if s.Bind == "STB_LOCAL" {
				kind = "t"
			}
			fmt.Fprintf(&listing, "0000000000000000 %s %s\n", kind, s.Name)
		}
	}
	for _, ap := range attachPoints {
		if ap.Kind.atFunction() {
			want[ap.Name] = true
		}
	}
	syms, err := readKallsyms(strings.NewReader(listing.String()), want)
	if err != nil {
		t.Fatal(err)
	}
	k.view = kernelView{btf: spec, syms: syms}
	return k
}

func (k depsurfKernel) format(group, event string) (map[string]tpField, error) {
	f, ok := k.formats[event]
	if !ok {
		return nil, fs.ErrNotExist // asked of the dataset (the manifest says so), and not there
	}
	return f, nil
}

// depsurfVerdict is one line of verdicts.txt.
func depsurfVerdict(out *AttachOutlook, v AttachVerdict) string {
	state := "used"
	if !out.Used(v) {
		state = "unused"
	}
	var verdict string
	switch {
	case v.Absent:
		verdict = "absent"
	case v.Refused != "":
		verdict = "refused: " + v.Refused
	case v.Relocated:
		verdict = "whole, relocated (CO-RE)"
	case len(v.Gaps) > 0:
		verdict = "partial: " + strings.Join(v.Gaps, "; ")
	default:
		verdict = "whole"
	}
	return fmt.Sprintf("%-10s %-27s %-10s %-6s %s", v.Kind, v.Point(), v.Collector, state, verdict)
}

func TestAttachPointsAcrossDepSurfKernels(t *testing.T) {
	host, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("this host has no kernel BTF to resolve the dataset's typedefs: %v", err)
	}
	var m dsManifest
	raw, err := os.ReadFile(filepath.Join(depsurfDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}

	// The excerpt holds every event and function the programs hook: one it
	// was never asked for would read as a kernel without it.
	asked := map[string]bool{}
	for _, e := range m.Events {
		asked[e] = true
	}
	for _, f := range m.Functions {
		asked["kprobe/"+f] = true
	}
	var missing []string
	for _, ap := range attachPoints {
		key := "kprobe/" + ap.Name
		if ap.Kind == AttachKindRawTP {
			key = "tp_btf/" + ap.Name
		}
		if !asked[key] {
			missing = append(missing, key)
		}
	}
	for _, tp := range tracepointPrograms(t) {
		group, event, _ := tracepointEvent(tp.prog.SectionName)
		if !asked[group+"/"+event] {
			missing = append(missing, group+"/"+event)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("the DepSurf excerpt was not asked for %v: run `make depsurf`", missing)
	}

	// The fork program as it was before #210: child_pid read at 20, the 6.16
	// layout, on every kernel.
	preFix := &btf.Struct{Name: "sched_process_fork_args", Size: 24, Members: []btf.Member{
		member("_pad", cU64, 0), member("parent_comm", cInt, 8), member("parent_pid", cInt, 12),
		member("child_comm", cInt, 16), member("child_pid", cInt, 20),
	}}
	// The threads program's sched_wakeup record before members were named
	// only when read: prio and target_cpu declared, at the 5.14+ offsets.
	preNamed := &btf.Struct{Name: "sched_wakeup_args", Size: 36, Members: []btf.Member{
		member("_pad", cU64, 0), member("comm", &btf.Array{Index: cInt, Type: &btf.Int{Name: "char", Size: 1}, Nelems: 16}, 8),
		member("pid", cInt, 24), member("prio", cInt, 28), member("target_cpu", cInt, 32),
	}}
	movedTargetCPU := 0

	var golden bytes.Buffer
	fmt.Fprintf(&golden, "# %s at %s, through ptop's own checks.\n", m.Dataset, m.Commit)
	fmt.Fprintf(&golden, "# Regenerate: go test -tags ebpf -run DepSurf ./internal/bpf -update\n")
	for _, img := range m.Images {
		k := loadDepSurfKernel(t, img, host)
		out := k.view.outlook(tracepointObjects(), k.format)
		if out.TracepointsErr != "" {
			t.Errorf("%s: %s", img, out.TracepointsErr)
		}
		fmt.Fprintf(&golden, "\n== %s\n", img)
		lines := make([]string, 0, len(out.Verdicts))
		for _, v := range out.Verdicts {
			lines = append(lines, depsurfVerdict(out, v))
			// A probe a supported kernel would fail. drops is unsupported before 5.17,
			// and says so.
			if out.Used(v) && v.Required && v.Refused != "" && !(v.Collector == "drops" && slices.Contains([]string{"5.8", "5.11", "5.13", "5.15"}, img[:strings.LastIndex(img[:strings.Index(img, "-")], ".")])) {
				t.Errorf("%s: %s %s, which %s needs, is refused: %s", img, v.Kind, v.Point(), v.Collector, v.Refused)
			}
			if v.Point() == "sched:sched_process_fork" && (!v.Relocated || v.Refused != "") {
				t.Errorf("%s: the fork program: relocated %v, refused %q", img, v.Relocated, v.Refused)
			}
		}
		sort.Strings(lines)
		for _, l := range lines {
			golden.WriteString(l + "\n")
		}
		lane := "tracepoints"
		if out.NetKprobeLane {
			lane = "kprobes"
		}
		fmt.Fprintf(&golden, "network bytes on the %s\n", lane)
		names := make([]string, 0, len(k.groups))
		for name := range k.groups {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			g := k.groups[name]
			var into, syms []string
			for _, f := range g.Funcs {
				into = append(into, f.CallerInline...)
			}
			for _, s := range g.Symbols {
				syms = append(syms, s.Name)
			}
			slices.Sort(into)
			fmt.Fprintf(&golden, "dwarf      %-27s inlined: %s; inlined into %v; symbols %v\n",
				name, g.InlineType, slices.Compact(into), syms)
		}

		// #210's bug, against the kernel it would have run on: every image
		// predates 6.16, and the check refuses the old read.
		why := checkLayout(preFix, k.formats["sched_process_fork"])
		if !strings.Contains(why, "reads child_pid at offset 20 (4 bytes), and this kernel has it at offset 44 (4 bytes)") {
			t.Errorf("%s: the pre-#210 fork program: %q", img, why)
		}

		// A member named and never read refuses the program wherever only
		// that member moved, and the threads program runs there today.
		why = checkLayout(preNamed, k.formats["sched_wakeup"])
		if k.formats["sched_wakeup"]["target_cpu"].Offset == 36 {
			movedTargetCPU++
			if !strings.Contains(why, "reads target_cpu at offset 32 (4 bytes), and this kernel has it at offset 36 (4 bytes)") {
				t.Errorf("%s: sched_wakeup with target_cpu named: %q", img, why)
			}
		} else if why != "" {
			t.Errorf("%s: sched_wakeup with target_cpu named, where it did not move: %q", img, why)
		}
	}
	if movedTargetCPU == 0 {
		t.Error("no image has sched_wakeup's target_cpu at 36: the named-means-read case is not exercised")
	}

	path := filepath.Join(depsurfDir, "verdicts.txt")
	if *updateDepSurf {
		if err := os.WriteFile(path, golden.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v: run with -update to write it", err)
	}
	if !bytes.Equal(want, golden.Bytes()) {
		t.Errorf("the verdicts across the DepSurf kernels changed. If the change is meant, rerun with -update "+
			"and say why in the commit. Got:\n%s", golden.String())
	}
}
