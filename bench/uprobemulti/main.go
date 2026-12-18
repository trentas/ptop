//go:build linux

// Command uprobemulti measures whether a uprobe attaches without CAP_SYS_ADMIN
// through a BPF_TRACE_UPROBE_MULTI link (#218), next to the perf_uprobe PMU
// path every uprobe in ptop takes today. `make uprobe-multi` builds it and
// run.sh drives it; the results are in docs/uprobe-multi-caps.md.
//
// Each cell attaches one counting program to one probe of a planted target,
// with a pid filter, by one path, and grades it against the target's own
// count: a twin of the target runs the same calls beside it, so a count of
// twice the calls is a filter that did not hold. The attach is the raw
// BPF_LINK_CREATE, so the errno in the table is the kernel's own: cilium/ebpf
// answers a failed link with its feature probe's error when that probe fails
// too.
//
//	uprobemulti -dir D -set A -n N -libc P,P -ssl P,P -usdt P,P -go P,P
//	uprobemulti target-go D N       the Go target (runtime.mallocgc)
package main

import (
	"debug/elf"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "target-go" {
		targetGo(os.Args[2:])
		return
	}
	if err := measure(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "uprobemulti:", err)
		os.Exit(1)
	}
}

type probe struct {
	name   string
	kind   string // the target group: libc, ssl, usdt, go
	lib    string // a mapped file whose base name starts with this; "" is the executable
	sym    string
	ret    bool
	refCtr string // the semaphore's symbol, in the same file
}

var probes = []probe{
	{name: "malloc entry", kind: "libc", lib: "libc.so", sym: "malloc"},
	{name: "malloc return", kind: "libc", lib: "libc.so", sym: "malloc", ret: true},
	{name: "free entry", kind: "libc", lib: "libc.so", sym: "free"},
	{name: "runtime.mallocgc entry", kind: "go", sym: "runtime.mallocgc"},
	{name: "SSL_write entry", kind: "ssl", lib: "libssl.so", sym: "SSL_write"},
	{name: "SSL_read return", kind: "ssl", lib: "libssl.so", sym: "SSL_read", ret: true},
	{name: "USDT site + semaphore", kind: "usdt", sym: "ptop_usdt_nop", refCtr: "ptop_sema"},
}

func measure(args []string) error {
	fs := flag.NewFlagSet("uprobemulti", flag.ExitOnError)
	dir := fs.String("dir", "", "the directory the targets watch")
	set := fs.String("set", "?", "the capability set's label, for the table")
	n := fs.Int("n", 0, "calls per round, as the targets were started with")
	targets := map[string]*string{}
	for _, k := range []string{"libc", "ssl", "usdt", "go"} {
		targets[k] = fs.String(k, "", "pid,twin of the "+k+" target")
	}
	_ = fs.Parse(args)
	if *dir == "" || *n <= 0 {
		return errors.New("-dir and -n are required")
	}

	header()
	rounds := map[string]int{}
	for _, p := range probes {
		pids, err := parsePair(*targets[p.kind])
		if err != nil {
			fmt.Printf("cell\t%s\t%s\t-\tno target: %v\n", *set, p.name, err)
			continue
		}
		path, off, ref, err := resolve(pids[0], p)
		if err != nil {
			fmt.Printf("cell\t%s\t%s\t-\tresolve: %v\n", *set, p.name, err)
			continue
		}
		var baseNs float64
		for _, mode := range []string{"none", "perf", "multi", "none"} {
			c := cell{set: *set, probe: p, mode: mode, n: *n}
			c.run(*dir, rounds, pids, path, off, ref)
			if mode == "none" && c.ns > 0 && baseNs == 0 {
				baseNs = c.ns
			}
			c.print(baseNs)
		}
	}
	return nil
}

func header() {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return "unreadable: " + err.Error()
		}
		return strings.TrimSpace(string(b))
	}
	var u unix.Utsname
	_ = unix.Uname(&u)
	dumpable, _ := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	capEff := ""
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "CapEff:") {
				capEff = strings.TrimSpace(strings.TrimPrefix(l, "CapEff:"))
			}
		}
	}
	fmt.Printf("# kernel %s %s\n", unix.ByteSliceToString(u.Release[:]), unix.ByteSliceToString(u.Machine[:]))
	fmt.Printf("# uid %d euid %d, dumpable %d, CapEff %s (%s)\n", os.Getuid(), os.Geteuid(), dumpable, capEff, capNames(capEff))
	fmt.Printf("# perf_event_paranoid %s, unprivileged_bpf_disabled %s, lsm %s\n",
		read("/proc/sys/kernel/perf_event_paranoid"), read("/proc/sys/kernel/unprivileged_bpf_disabled"), read("/sys/kernel/security/lsm"))
	fmt.Println("# cell\tset\tprobe\tpath\tresult\tevents\tcalls\ttwin calls\tsemaphore at start\tns per call\tns per event over none")
}

func capNames(hex string) string {
	v, err := strconv.ParseUint(hex, 16, 64)
	if err != nil {
		return "?"
	}
	names := map[int]string{unix.CAP_SYS_ADMIN: "sys_admin", unix.CAP_SYS_PTRACE: "sys_ptrace",
		unix.CAP_DAC_READ_SEARCH: "dac_read_search", unix.CAP_PERFMON: "perfmon", unix.CAP_BPF: "bpf"}
	var out []string
	for bit := 0; bit < 64; bit++ {
		if v&(1<<bit) == 0 {
			continue
		}
		if s, ok := names[bit]; ok {
			out = append(out, s)
		} else {
			out = append(out, fmt.Sprint("cap", bit))
		}
	}
	return strings.Join(out, ",")
}

func parsePair(s string) ([2]int, error) {
	var out [2]int
	f := strings.Split(s, ",")
	if len(f) != 2 {
		return out, fmt.Errorf("want pid,twin, got %q", s)
	}
	for i := range f {
		v, err := strconv.Atoi(f[i])
		if err != nil {
			return out, err
		}
		out[i] = v
	}
	return out, nil
}

// resolve names the file a probe goes in, as the target maps it, and the file
// offsets of its symbol and semaphore.
func resolve(pid int, p probe) (path string, off, ref uint64, err error) {
	if p.lib == "" {
		path, err = os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	} else {
		path, err = mappedFile(pid, p.lib)
	}
	if err != nil {
		return "", 0, 0, err
	}
	f, err := elf.Open(path)
	if err != nil {
		return "", 0, 0, err
	}
	defer f.Close()
	if off, err = fileOffset(f, p.sym, false); err != nil {
		return "", 0, 0, err
	}
	if p.refCtr != "" {
		if ref, err = fileOffset(f, p.refCtr, true); err != nil {
			return "", 0, 0, err
		}
	}
	return path, off, ref, nil
}

func mappedFile(pid int, prefix string) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 6 && strings.HasPrefix(filepath.Base(f[5]), prefix) {
			return f[5], nil
		}
	}
	return "", fmt.Errorf("pid %d maps no %s*", pid, prefix)
}

// fileOffset converts a symbol's address to its offset in the file, through
// the loadable segment that holds it. A semaphore has to be in the file, not
// in the segment's zero-filled tail, for the kernel to find it.
func fileOffset(f *elf.File, name string, data bool) (uint64, error) {
	var syms []elf.Symbol
	if s, err := f.DynamicSymbols(); err == nil {
		syms = append(syms, s...)
	}
	if s, err := f.Symbols(); err == nil {
		syms = append(syms, s...)
	}
	for _, s := range syms {
		if s.Name != name || s.Value == 0 {
			continue
		}
		for _, p := range f.Progs {
			if p.Type != elf.PT_LOAD || s.Value < p.Vaddr || s.Value >= p.Vaddr+p.Memsz {
				continue
			}
			if data && s.Value-p.Vaddr >= p.Filesz {
				return 0, fmt.Errorf("%s is past the file's end of its segment", name)
			}
			return s.Value - p.Vaddr + p.Off, nil
		}
	}
	return 0, fmt.Errorf("no symbol %s", name)
}

type cell struct {
	set    string
	probe  probe
	mode   string // none, perf, multi
	n      int
	result string
	events uint64
	calls  [2]int64
	sema   int64
	ns     float64 // per call, the target's own clock
}

func (c *cell) run(dir string, rounds map[string]int, pids [2]int, path string, off, ref uint64) {
	var m *ebpf.Map
	var closer io.Closer
	c.result = "ok"
	if c.mode != "none" {
		var prog *ebpf.Program
		var err error
		m, prog, err = counter(c.mode == "multi")
		if err != nil {
			c.result = "load: " + errnoText(err)
			return
		}
		defer m.Close()
		defer prog.Close()
		if c.mode == "perf" {
			closer, err = attachPerf(prog, path, off, ref, c.probe.ret, pids[0])
		} else {
			closer, err = attachMulti(prog, path, off, ref, c.probe.ret, pids[0])
		}
		if err != nil {
			c.result = "attach: " + errnoText(err)
			return
		}
		defer closer.Close()
	}

	r := rounds[c.probe.kind]
	rounds[c.probe.kind] = r + 1
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("go.%s.%d", c.probe.kind, r)), nil, 0o644); err != nil {
		c.result = "round: " + err.Error()
		return
	}
	for i, pid := range pids {
		ns, calls, sema, err := waitDone(dir, c.probe.kind, pid, r)
		if err != nil {
			c.result = "round: " + err.Error()
			return
		}
		c.calls[i] = calls
		if i == 0 {
			c.sema = sema
			if calls > 0 {
				c.ns = float64(ns) / float64(c.n)
			}
		}
	}
	if m != nil {
		var v uint64
		if err := m.Lookup(uint32(0), &v); err != nil {
			c.result = "read: " + err.Error()
			return
		}
		c.events = v
	}
}

func (c *cell) print(baseNs float64) {
	if c.result != "ok" {
		fmt.Printf("cell\t%s\t%s\t%s\t%s\n", c.set, c.probe.name, c.mode, c.result)
		return
	}
	events, cost := "-", "-"
	if c.mode != "none" {
		events = fmt.Sprint(c.events)
		if c.events > 0 && baseNs > 0 {
			cost = fmt.Sprintf("%.0f", (c.ns-baseNs)*float64(c.n)/float64(c.events))
		}
	}
	sema := "-"
	if c.probe.refCtr != "" {
		sema = fmt.Sprint(c.sema)
	}
	fmt.Printf("cell\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%.1f\t%s\n",
		c.set, c.probe.name, c.mode, c.result, events, c.calls[0], c.calls[1], sema, c.ns, cost)
}

func waitDone(dir, kind string, pid, r int) (ns, calls, sema int64, err error) {
	p := filepath.Join(dir, fmt.Sprintf("done.%s.%d.%d", kind, pid, r))
	deadline := time.Now().Add(60 * time.Second)
	for {
		b, err := os.ReadFile(p)
		if err == nil {
			for _, f := range strings.Fields(string(b)) {
				k, v, _ := strings.Cut(f, "=")
				x, _ := strconv.ParseInt(v, 10, 64)
				switch k {
				case "ns":
					ns = x
				case "calls":
					calls = x
				case "sema":
					sema = x
				}
			}
			return ns, calls, sema, nil
		}
		if time.Now().After(deadline) {
			return 0, 0, 0, fmt.Errorf("pid %d never finished round %d", pid, r)
		}
		time.Sleep(time.Millisecond)
	}
}

// counter is the smallest program that proves a probe fired: one atomic add
// to a one-slot array per hit. A multi link needs the program loaded with its
// attach type; the perf path refuses one loaded that way.
func counter(multi bool) (*ebpf.Map, *ebpf.Program, error) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		return nil, nil, err
	}
	spec := &ebpf.ProgramSpec{
		Type:    ebpf.Kprobe,
		License: "GPL",
		Instructions: asm.Instructions{
			asm.LoadMapPtr(asm.R1, m.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -4),
			asm.StoreImm(asm.RFP, -4, 0, asm.Word),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "out"),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
			asm.Return(),
		},
	}
	if multi {
		spec.AttachType = ebpf.AttachTraceUprobeMulti
	}
	p, err := ebpf.NewProgram(spec)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, p, nil
}

// attachPerf is the path ptop takes today: perf_event_open(2) on the
// perf_uprobe PMU, through cilium/ebpf.
func attachPerf(prog *ebpf.Program, path string, off, ref uint64, ret bool, pid int) (io.Closer, error) {
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, err
	}
	opts := &link.UprobeOptions{PID: pid, Address: off, RefCtrOffset: ref}
	if ret {
		return ex.Uretprobe("probe", prog, opts)
	}
	return ex.Uprobe("probe", prog, opts)
}

// The kernel's bpf_attr for BPF_LINK_CREATE of a uprobe multi link
// (include/uapi/linux/bpf.h).
type uprobeMultiAttr struct {
	progFd        uint32
	targetFd      uint32
	attachType    uint32
	flags         uint32
	path          uint64
	offsets       uint64
	refCtrOffsets uint64
	cookies       uint64
	cnt           uint32
	multiFlags    uint32
	pid           uint32
	_             uint32
}

const (
	bpfLinkCreate         = 28
	bpfTraceUprobeMulti   = 48
	bpfFUprobeMultiReturn = 1
)

type fdCloser int

func (f fdCloser) Close() error { return unix.Close(int(f)) }

func attachMulti(prog *ebpf.Program, path string, off, ref uint64, ret bool, pid int) (io.Closer, error) {
	p, err := unix.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	offs, refs := []uint64{off}, []uint64{ref}
	attr := uprobeMultiAttr{
		progFd:     uint32(prog.FD()),
		attachType: bpfTraceUprobeMulti,
		path:       uint64(uintptr(unsafe.Pointer(p))),
		offsets:    uint64(uintptr(unsafe.Pointer(&offs[0]))),
		cnt:        1,
		pid:        uint32(pid),
	}
	if ref != 0 {
		attr.refCtrOffsets = uint64(uintptr(unsafe.Pointer(&refs[0])))
	}
	if ret {
		attr.multiFlags = bpfFUprobeMultiReturn
	}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, bpfLinkCreate, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	runtime.KeepAlive(p)
	runtime.KeepAlive(offs)
	runtime.KeepAlive(refs)
	if errno != 0 {
		return nil, errno
	}
	return fdCloser(fd), nil
}

func errnoText(err error) string {
	var errno unix.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("%s (%v)", unix.ErrnoName(errno), err)
	}
	return err.Error()
}

var sink []byte

// targetGo is the Go target: n heap allocations a round, each one call of
// runtime.mallocgc.
func targetGo(args []string) {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: uprobemulti target-go <dir> <calls per round>")
		os.Exit(2)
	}
	dir := args[0]
	n, _ := strconv.Atoi(args[1])
	for r := 0; ; r++ {
		gp := filepath.Join(dir, fmt.Sprintf("go.go.%d", r))
		for {
			if _, err := os.Stat(gp); err == nil {
				break
			}
			if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t0 := time.Now()
		for i := 0; i < n; i++ {
			sink = make([]byte, 64)
		}
		ns := time.Since(t0).Nanoseconds()
		tmp := filepath.Join(dir, fmt.Sprintf(".done.go.%d.%d", os.Getpid(), r))
		_ = os.WriteFile(tmp, []byte(fmt.Sprintf("ns=%d calls=%d sema=0\n", ns, n)), 0o644)
		_ = os.Rename(tmp, filepath.Join(dir, fmt.Sprintf("done.go.%d.%d", os.Getpid(), r)))
	}
}
