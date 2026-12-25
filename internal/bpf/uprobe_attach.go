//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Two ways a uprobe reaches the kernel, and why ptop tries both (#218).
//
// The perf path, the only one before, creates the dynamic perf_uprobe PMU in
// perf_event_open(2), whose gate is CAP_SYS_ADMIN (#117). A
// BPF_TRACE_UPROBE_MULTI link (6.6+) attaches through bpf(BPF_LINK_CREATE)
// instead, which checks no capability of its own: measured on 7.0 and 7.3,
// every kind of uprobe ptop attaches attaches that way without CAP_SYS_ADMIN,
// and costs what the perf path costs (docs/uprobe-multi-caps.md). Upstream may
// gate it later, as it gated the PMU in 6.16, so nothing here infers the path
// from the kernel version: each site is tried on the multi link, then on the
// perf path, and the tracer reports the path its sites took.
//
// A program loaded for the multi link (expected_attach_type
// BPF_TRACE_UPROBE_MULTI) is refused on a perf link, and a perf one on a multi
// link. So the multi link runs a second copy of the tracer's uprobe programs,
// loaded into a collection that shares every map with the first: the loader's
// setup (the target filter, sampling rates, the ring) is done once and serves
// both.

// uprobeSite is one place a program attaches.
type uprobeSite struct {
	prog   string // the program, by name in the collection
	sym    string // the symbol: resolved by cilium/ebpf when off is 0, and named in errors
	off    uint64 // the file offset; 0 resolves sym
	refCtr uint64 // a USDT semaphore's file offset; 0 for none
	ret    bool   // a return probe
}

func (s uprobeSite) String() string {
	kind := "uprobe"
	if s.ret {
		kind = "uretprobe"
	}
	if s.off != 0 {
		return fmt.Sprintf("%s %s at file offset %#x", kind, s.sym, s.off)
	}
	return fmt.Sprintf("%s %s", kind, s.sym)
}

// noUprobeMulti is the selftest's switch: set, a linker never tries the multi
// link, which is how the fallback is graded on a kernel that has one.
var noUprobeMulti atomic.Bool

// DisableUprobeMultiForSelftest makes every linker created after it take the
// perf path, until the returned function restores the default.
func DisableUprobeMultiForSelftest() (restore func()) {
	noUprobeMulti.Store(true)
	return func() { noUprobeMulti.Store(false) }
}

// uprobeLinker attaches one tracer's uprobes, on the multi link where the
// kernel takes it and on the perf path otherwise.
type uprobeLinker struct {
	ex   *link.Executable
	pid  int
	coll *ebpf.Collection // the tracer's own, loaded for the perf path

	multi    *ebpf.Collection // the same programs, loaded for the multi link; nil when unavailable
	multiErr error            // why the multi link was not used, once a site fell back
	perfOnly bool             // a site the multi link refused attached on the perf path

	viaMulti, viaPerf bool
}

// newUprobeLinker prepares a linker for the named programs of coll, which was
// loaded from spec. A multi-link copy that cannot be loaded is not an error:
// every site then takes the perf path, and a failure there says why the multi
// link was not tried.
func newUprobeLinker(spec *ebpf.CollectionSpec, coll *ebpf.Collection, ex *link.Executable, pid int, progs ...string) *uprobeLinker {
	l := &uprobeLinker{ex: ex, pid: pid, coll: coll}
	if noUprobeMulti.Load() {
		l.multiErr = errors.New("disabled by the selftest")
		return l
	}
	l.multi, l.multiErr = loadUprobeMulti(spec, coll, progs)
	return l
}

// loadUprobeMulti loads progs of spec for the multi link, every map replaced
// by coll's.
func loadUprobeMulti(spec *ebpf.CollectionSpec, coll *ebpf.Collection, progs []string) (*ebpf.Collection, error) {
	ms := spec.Copy()
	want := make(map[string]bool, len(progs))
	for _, p := range progs {
		if ms.Programs[p] == nil {
			return nil, fmt.Errorf("program %s missing", p)
		}
		want[p] = true
	}
	for name, p := range ms.Programs {
		if !want[name] {
			delete(ms.Programs, name)
			continue
		}
		p.AttachType = ebpf.AttachTraceUprobeMulti
	}
	repl := make(map[string]*ebpf.Map, len(ms.Maps))
	for name := range ms.Maps {
		m := coll.Maps[name]
		if m == nil {
			return nil, fmt.Errorf("map %s missing", name)
		}
		repl[name] = m
	}
	c, err := ebpf.NewCollectionWithOptions(ms, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		return nil, fmt.Errorf("load the programs for the uprobe multi link: %w", err)
	}
	return c, nil
}

// attach attaches s, on the multi link unless a site before it fell back.
// A site the multi link refuses is tried on the perf path, and if the perf
// path takes it, later sites skip the multi link: what the kernel refused once
// it refuses again. A site neither path takes returns the perf path's error
// with the multi link's beside it.
func (l *uprobeLinker) attach(s uprobeSite) (link.Link, error) {
	var multiErr error
	if l.multi != nil && !l.perfOnly {
		lk, err := l.attachMulti(s)
		if err == nil {
			l.viaMulti = true
			return lk, nil
		}
		multiErr = err
	} else {
		multiErr = l.multiErr
	}
	prog := l.coll.Programs[s.prog]
	if prog == nil {
		return nil, fmt.Errorf("program %s missing", s.prog)
	}
	opts := &link.UprobeOptions{PID: l.pid, Address: s.off, RefCtrOffset: s.refCtr}
	var (
		lk  link.Link
		err error
	)
	if s.ret {
		lk, err = l.ex.Uretprobe(s.sym, prog, opts)
	} else {
		lk, err = l.ex.Uprobe(s.sym, prog, opts)
	}
	if err != nil {
		if multiErr != nil {
			return nil, fmt.Errorf("%w; the uprobe multi link, which needs no CAP_SYS_ADMIN: %v", err, multiErr)
		}
		return nil, err
	}
	if multiErr != nil && !l.perfOnly {
		l.perfOnly, l.multiErr = true, multiErr
	}
	l.viaPerf = true
	return lk, nil
}

func (l *uprobeLinker) attachMulti(s uprobeSite) (link.Link, error) {
	prog := l.multi.Programs[s.prog]
	if prog == nil {
		return nil, fmt.Errorf("program %s missing", s.prog)
	}
	opts := &link.UprobeMultiOptions{PID: uint32(l.pid)}
	syms := []string{s.sym}
	if s.off != 0 {
		syms, opts.Addresses = nil, []uint64{s.off}
	}
	if s.refCtr != 0 {
		opts.RefCtrOffsets = []uint64{s.refCtr}
	}
	if s.ret {
		return l.ex.UretprobeMulti(syms, prog, opts)
	}
	return l.ex.UprobeMulti(syms, prog, opts)
}

// mode is the path the attached sites took, as ProbeStatus.Attach reports it.
func (l *uprobeLinker) mode() string {
	if l == nil {
		return ""
	}
	return uprobeAttachMode(l.viaMulti, l.viaPerf)
}

// close releases the multi-link programs. The tracer closes its links first.
func (l *uprobeLinker) close() {
	if l != nil && l.multi != nil {
		l.multi.Close()
		l.multi = nil
	}
}

// attachUprobeSites attaches the sites of one file, all of them or none. The
// linker is the caller's to close, after the links, on an error too.
func attachUprobeSites(spec *ebpf.CollectionSpec, coll *ebpf.Collection, path string, pid int, sites ...uprobeSite) (*uprobeLinker, []link.Link, error) {
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", path, err)
	}
	var progs []string
	for _, s := range sites {
		progs = append(progs, s.prog)
	}
	u := newUprobeLinker(spec, coll, ex, pid, progs...)
	var links []link.Link
	for _, s := range sites {
		l, err := u.attach(s)
		if err != nil {
			for _, l := range links {
				_ = l.Close()
			}
			return u, nil, uprobeAttachError("attach "+s.String(), err)
		}
		links = append(links, l)
	}
	return u, links, nil
}
