package bpf

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// A tracepoint hands its program the event's record, and the program reads it
// at offsets fixed when it was compiled (#210). The record is the event's
// definition, and definitions move: DepSurf measured 16% of tracepoints
// changed between LTS versions. sched:sched_process_fork is one of ptop's.
// Until 6.15 its comms were char[16] and child_pid sat at offset 44; 6.16
// made them __data_loc and child_pid moved to 20. The program read it at 20,
// loaded on every kernel, reported active, and on every kernel before 6.16
// read four bytes of the parent's name as the child's pid.
//
// So each tracepoint program is checked before it loads. Its context struct
// is in the object's BTF, with every member's name, offset and size. Each
// named member is compared with the field of that name in the kernel's own
// description of the record, <tracefs>/events/<group>/<event>/format. A
// member the kernel does not have, or has at another offset or size, refuses
// the program: it would read the wrong bytes, and a wrong value is worse than
// a gap. The format file sits beside the event's id, which the attach reads,
// so wherever a tracepoint can attach, its format can be read.
//
// Naming, in the C: a member whose name starts with "_" is padding and is not
// checked (the common header is one). A member whose name ends in "_" carries
// the kernel's name with the underscore added, for a name C reserves (errno).
// A member the program does not read is named as padding, so a kernel that
// moved it does not refuse the program. The tests hold the sources to it,
// from the bytecode: every load from the context lands in a named member, and
// every named member is loaded.
//
// A context struct with a CO-RE flavor (trace_event_raw_<event>___ptop, with
// preserve_access_index) is not checked against the format: the loader
// relocates its reads against the kernel's BTF, and a field the kernel does
// not have fails the load. That is how the fork program reads child_pid now.

// tracefsCandidates are the mount points cilium/ebpf looks for tracefs at, in
// the order it tries them. Every tracepoint attach resolves an event id under
// <mount>/events/<group>/<name>/id, so a mount ptop cannot read is a mount
// where no tracepoint collector starts.
var tracefsCandidates = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// errTracefsNotMounted: no candidate has an events directory.
var errTracefsNotMounted = errors.New("tracefs is not mounted")

// tpField is one field of an event's record, as its format file gives it.
type tpField struct {
	Offset, Size uint32
}

// parseTracepointFormat reads an event's format file: the fields of its
// record, by name. A line it cannot read is an error, never a field skipped:
// a field left out would refuse a program that reads it, for no reason.
func parseTracepointFormat(r io.Reader) (map[string]tpField, error) {
	out := map[string]tpField{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "field:") {
			continue
		}
		var name string
		var f tpField
		var haveOff, haveSize bool
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			key, val, ok := strings.Cut(part, ":")
			if !ok {
				continue
			}
			switch key {
			case "field":
				// "unsigned long args[6]", "__data_loc char[] parent_comm":
				// the name is the last word, without its dimension.
				decl := strings.Fields(val)
				if len(decl) > 0 {
					name, _, _ = strings.Cut(decl[len(decl)-1], "[")
				}
			case "offset", "size":
				n, err := strconv.ParseUint(val, 10, 32)
				if err != nil {
					return nil, fmt.Errorf("field line %q: %s: %w", line, key, err)
				}
				if key == "offset" {
					f.Offset, haveOff = uint32(n), true
				} else {
					f.Size, haveSize = uint32(n), true
				}
			}
		}
		if name == "" || !haveOff || !haveSize {
			return nil, fmt.Errorf("unreadable field line %q", line)
		}
		out[name] = f
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no fields in the format")
	}
	return out, nil
}

// tpFormats caches each event's format: it cannot change while the kernel
// runs. mislaid holds the selftest's planted offsets.
var tpFormats struct {
	sync.Mutex
	cache   map[string]map[string]tpField
	mislaid map[string]map[string]uint32
}

// readTracepointFormat returns an event's fields as the running kernel lays
// them out, with any offset the selftest planted.
func readTracepointFormat(group, event string) (map[string]tpField, error) {
	key := group + "/" + event
	tpFormats.Lock()
	f, ok := tpFormats.cache[key]
	tpFormats.Unlock()
	if !ok {
		var err error
		if f, err = readFormatFile(group, event); err != nil {
			return nil, err
		}
		tpFormats.Lock()
		if tpFormats.cache == nil {
			tpFormats.cache = map[string]map[string]tpField{}
		}
		tpFormats.cache[key] = f
		tpFormats.Unlock()
	}
	tpFormats.Lock()
	over := tpFormats.mislaid[key]
	tpFormats.Unlock()
	if len(over) == 0 {
		return f, nil
	}
	out := maps.Clone(f)
	for name, off := range over {
		size := uint32(4)
		if real, ok := f[name]; ok {
			size = real.Size
		}
		out[name] = tpField{Offset: off, Size: size}
	}
	return out, nil
}

// readFormatFile reads the format from the first tracefs whose events
// directory can be reached. Its answer stands: an event that tracefs does not
// list is an event the kernel does not have.
func readFormatFile(group, event string) (map[string]tpField, error) {
	var first error
	for _, root := range tracefsCandidates {
		if _, err := os.Stat(filepath.Join(root, "events")); err != nil {
			if first == nil && !errors.Is(err, fs.ErrNotExist) {
				first = err
			}
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, "events", group, event, "format"))
		if err != nil {
			return nil, err
		}
		f, err := parseTracepointFormat(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("%s:%s format: %w", group, event, err)
		}
		return f, nil
	}
	if first == nil {
		first = errTracefsNotMounted
	}
	return nil, first
}

// MislayTracepointForSelftest makes the layout check read one field of an
// event at another offset, as a kernel that moved the field would describe
// it, and returns what undoes it. It plants the defect the check exists for:
// the selftest grades that the probe behind the event refuses it.
func MislayTracepointForSelftest(group, event, field string, offset uint32) (restore func()) {
	key := group + "/" + event
	tpFormats.Lock()
	defer tpFormats.Unlock()
	if tpFormats.mislaid == nil {
		tpFormats.mislaid = map[string]map[string]uint32{}
	}
	if tpFormats.mislaid[key] == nil {
		tpFormats.mislaid[key] = map[string]uint32{}
	}
	tpFormats.mislaid[key][field] = offset
	return func() {
		tpFormats.Lock()
		defer tpFormats.Unlock()
		delete(tpFormats.mislaid[key], field)
	}
}

// tracepointEvent returns the event a program's section names:
// tracepoint/<group>/<event>, or tp/<group>/<event>.
func tracepointEvent(section string) (group, event string, ok bool) {
	kind, rest, ok := strings.Cut(section, "/")
	if !ok || (kind != "tracepoint" && kind != "tp") {
		return "", "", false
	}
	group, event, ok = strings.Cut(rest, "/")
	if !ok || group == "" || event == "" || strings.Contains(event, "/") {
		return "", "", false
	}
	return group, event, true
}

// ctxStruct is the struct a program's context points to, from the object's
// BTF: the record as the program lays it out.
func ctxStruct(p *ebpf.ProgramSpec) (*btf.Struct, error) {
	if len(p.Instructions) == 0 {
		return nil, errors.New("the program has no instructions")
	}
	fn := btf.FuncMetadata(&p.Instructions[0])
	if fn == nil {
		return nil, errors.New("the object's BTF does not describe the program")
	}
	fp, ok := fn.Type.(*btf.FuncProto)
	if !ok || len(fp.Params) == 0 {
		return nil, errors.New("the object's BTF names no context argument")
	}
	ptr, ok := btf.UnderlyingType(fp.Params[0].Type).(*btf.Pointer)
	if ok {
		if s, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct); ok {
			return s, nil
		}
	}
	return nil, fmt.Errorf("its context is %s, not a pointer to a struct", typeString(fp.Params[0].Type))
}

// relocatedStruct reports whether a struct is a CO-RE flavor of a kernel
// type, which the loader relocates: name___flavor.
func relocatedStruct(s *btf.Struct) (kernelName string, ok bool) {
	base, _, ok := strings.Cut(s.Name, "___")
	return base, ok && base != ""
}

// tpCheck is what the running kernel says about one tracepoint program.
type tpCheck struct {
	Group, Event string
	// Relocated: the program reads the record through CO-RE, so it was not
	// checked against the format.
	Relocated bool
	ctx       *btf.Struct
	// Refused is why the program must not load. Empty when it may.
	Refused string
	// Err is why the format could not be read: nothing was checked, and the
	// attach will say what is wrong.
	Err error
}

// checkTracepointProgram checks one program, if it is a tracepoint's.
func checkTracepointProgram(p *ebpf.ProgramSpec, format func(group, event string) (map[string]tpField, error)) (tpCheck, bool) {
	group, event, ok := tracepointEvent(p.SectionName)
	if !ok {
		return tpCheck{}, false
	}
	c := tpCheck{Group: group, Event: event}
	s, err := ctxStruct(p)
	if err != nil {
		c.Refused = "the program's reads cannot be checked: " + err.Error()
		return c, true
	}
	c.ctx = s
	if _, ok := relocatedStruct(s); ok {
		c.Relocated = true
		// Its fields are the BTF's to check. An event can share its record's
		// type with others, and be absent where they are not.
		if _, err := format(group, event); errors.Is(err, fs.ErrNotExist) {
			c.Err = err
		}
		return c, true
	}
	fields, err := format(group, event)
	if err != nil {
		c.Err = err
		return c, true
	}
	c.Refused = checkLayout(s, fields)
	return c, true
}

// checkLayout compares each named member of a program's context struct with
// the kernel's field of that name, and says every one that differs. A member
// the program does not read is named as padding (a leading _), so it is not
// compared: TestEveryNamedMemberIsRead holds the sources to that.
func checkLayout(s *btf.Struct, fields map[string]tpField) string {
	var bad []string
	for _, m := range s.Members {
		if m.Name == "" || strings.HasPrefix(m.Name, "_") {
			continue
		}
		name := strings.TrimSuffix(m.Name, "_")
		off := m.Offset.Bytes()
		if m.BitfieldSize != 0 {
			bad = append(bad, fmt.Sprintf("%s is a bitfield, which the check cannot compare", name))
			continue
		}
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s has no size in the object's BTF: %v", name, err))
			continue
		}
		f, ok := fields[name]
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("the program reads %s at offset %d, and this kernel's record has no %s",
				name, off, name))
		case f.Offset != off || f.Size != uint32(size):
			bad = append(bad, fmt.Sprintf("the program reads %s at offset %d (%d bytes), and this kernel has it at offset %d (%d bytes)",
				name, off, size, f.Offset, f.Size))
		}
	}
	return strings.Join(bad, "; ")
}

// checkRelocated says why a CO-RE context struct cannot be relocated against
// the kernel's BTF: the type or a member it reads is missing. Empty when it
// can. The load would fail on the same thing; --caps says it beforehand.
func checkRelocated(s *btf.Struct, kernel *btf.Spec) string {
	base, _ := relocatedStruct(s)
	var ks *btf.Struct
	if err := kernel.TypeByName(base, &ks); err != nil {
		return fmt.Sprintf("the program reads the record as %s, and the kernel's BTF has no such type", base)
	}
	have := map[string]bool{}
	for _, m := range ks.Members {
		have[m.Name] = true
	}
	var missing []string
	for _, m := range s.Members {
		if !have[m.Name] {
			missing = append(missing, m.Name)
		}
	}
	if len(missing) > 0 {
		return fmt.Sprintf("the program reads %s from %s, and this kernel's has no such member",
			strings.Join(missing, ", "), base)
	}
	return ""
}

// loadCollectionSpec parses one of the embedded objects and checks each of
// its tracepoint programs against this kernel's layout of the record (#210).
// A refused program named in optional is taken out of the spec and returned
// with why (the field and both layouts), for its loader to report as a gap. Any other refusal is an error,
// and the collector fails naming the field. Every loader parses its object
// here, so no tracepoint program loads unchecked
// (TestObjectsAreLoadedThroughTheLayoutCheck).
func loadCollectionSpec(obj []byte, what string, optional ...string) (*ebpf.CollectionSpec, map[string]string, error) {
	spec, err := parseObject(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s BPF object: %w", what, err)
	}
	refused := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		c, ok := checkTracepointProgram(spec.Programs[name], readTracepointFormat)
		if !ok || c.Refused == "" {
			continue
		}
		if !slices.Contains(optional, name) {
			return nil, nil, fmt.Errorf("tracepoint %s:%s refused: %s", c.Group, c.Event, c.Refused)
		}
		delete(spec.Programs, name)
		refused[name] = c.Refused
	}
	return spec, refused, nil
}

// parseObject parses an embedded object without checking it: for reading what
// its programs are, never for loading them. A loader uses loadCollectionSpec.
func parseObject(obj []byte) (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
}

// tpObject is an embedded object and the collector it feeds, for --caps.
type tpObject struct {
	Collector string
	Obj       []byte
}

// tracepointRole is how a refused tracepoint program weighs on its probe,
// where it does not fail it. The loaders decide it in code; this is what
// --caps predicts from.
var tracepointRoles = map[string]struct {
	optional bool
	lane     string
}{
	// The lineage runs on whichever of the three sched events attached, and
	// the grace window and the OOM victim are additions to it (#241). Each
	// one missing is a gap.
	"lifecycle/handle_fork":   {optional: true},
	"lifecycle/handle_exec":   {optional: true},
	"lifecycle/handle_exit":   {optional: true},
	"lifecycle/handle_signal": {optional: true},
	"lifecycle/handle_oom":    {optional: true},
	// SELinux's event, absent on a kernel without it.
	"security/tp_selinux_audited": {optional: true},
	// The socket of an SSL whose SSL_set_fd was not seen (#297).
	"tls/handle_enter_tls": {optional: true},
	// Node mode runs on whichever of its hooks attached (#214).
	"node/handle_node_exec": {optional: true},
	"node/handle_node_tcp":  {optional: true},
	"node/handle_node_exit": {optional: true},
	"node/handle_node_oom":  {optional: true},
	// One is of 5.18, one of ext4's, and one of x86 (#239).
	"node/handle_node_block_error":   {optional: true},
	"node/handle_node_fs_error":      {optional: true},
	"node/handle_node_machine_check": {optional: true},
	// The byte lane from 6.4; the kprobes stand in for it.
	"network/handle_send_length": {lane: netTracepointLaneName},
	"network/handle_recv_length": {lane: netTracepointLaneName},
}

// netTracepointLaneName is when network's byte tracepoints are used.
const netTracepointLaneName = "bytes, on kernels from 6.4"

// measureTracepoints checks every tracepoint program of every embedded
// object against the running kernel, for --caps. errText is why none could
// be checked: tracefs unreadable, or not mounted.
func measureTracepoints(objs []tpObject, kernel *btf.Spec,
	format func(group, event string) (map[string]tpField, error)) (out []AttachVerdict, errText string) {
	for _, o := range objs {
		if len(o.Obj) == 0 {
			continue
		}
		spec, err := parseObject(o.Obj)
		if err != nil {
			return nil, fmt.Sprintf("parse the %s object: %v", o.Collector, err)
		}
		for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
			c, ok := checkTracepointProgram(spec.Programs[name], format)
			if !ok {
				continue
			}
			role := tracepointRoles[o.Collector+"/"+name]
			v := AttachVerdict{Collector: o.Collector, Kind: AttachKindTracepoint, Name: c.Event, Group: c.Group,
				Lane: role.lane, Required: !role.optional && role.lane == "", Relocated: c.Relocated}
			switch {
			case c.Relocated && c.Err != nil && !v.Required:
				v.Absent = true
			case c.Relocated:
				if kernel != nil {
					v.Refused = checkRelocated(c.ctx, kernel)
				}
			case c.Err != nil && (errors.Is(c.Err, errTracefsNotMounted) || errors.Is(c.Err, fs.ErrPermission)):
				return nil, fmt.Sprintf("tracefs could not be read: %v", c.Err)
			case c.Err != nil && errors.Is(c.Err, fs.ErrNotExist) && v.Required:
				v.Refused = "this kernel has no such event"
			case c.Err != nil && errors.Is(c.Err, fs.ErrNotExist):
				v.Absent = true
			case c.Err != nil:
				v.Refused = fmt.Sprintf("its format could not be read: %v", c.Err)
			default:
				v.Refused = c.Refused
			}
			out = append(out, v)
		}
	}
	return out, ""
}
