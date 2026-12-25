//go:build linux && ebpf

package bpf

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/trentas/ptop/pkg/symbol"
)

// goDialSymbol connects to one address, of those a name has.
const goDialSymbol = "net.(*sysDialer).dialSingle"

// ResolverTracer loads resolver.bpf.o: the names the target resolved through
// its libc, and those a Go target dialled, with their addresses (#217).
type ResolverTracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	uprobes  []*uprobeLinker
	rb       *ringbuf.Reader
	counters *ebpf.Map
	gaps     []string

	// LibC and Go say which of the two attached.
	LibC, Go bool
}

// resolverPoll is how often the reader reads the ring when no record woke it.
const resolverPoll = 50 * time.Millisecond

// OpenResolverTracer attaches to the libc mapped into pid, to the Go program it
// runs, or to both. ErrNoResolver when it is neither.
func OpenResolverTracer(pid int) (*ResolverTracer, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	if err := refuseCompatTarget(pid, "resolver"); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	// The maps first: a target whose /proc is refused has to say so, and not
	// that it has no libc.
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, targetReadError("read the target's mappings", err)
	}
	f.Close()
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	libc, _, _, libcErr := resolveLibc(pid)
	dialAt, networkAt, goErr := goDialSite(exe)
	if libcErr != nil && errors.Is(goErr, errNoGoDialer) {
		return nil, ErrNoResolver
	}

	spec, _, err := loadCollectionSpec(resolverBPFObj, "resolver")
	if err != nil {
		return nil, err
	}
	ring := spec.Maps["resolver_events"]
	if ring == nil {
		return nil, errors.New("resolver_events ringbuf missing")
	}
	wake := uint64(ring.MaxEntries / 4)
	if resolverRingBytes != 0 {
		ring.MaxEntries, wake = resolverRingBytes, math.MaxUint64
	}
	if err := spec.Variables["wake_bytes"].Set(wake); err != nil {
		return nil, fmt.Errorf("resolver: set wake_bytes: %w", err)
	}
	if goErr == nil {
		if err := spec.Variables["go_network_at"].Set(networkAt + resolverGoShift); err != nil {
			return nil, fmt.Errorf("resolver: set go_network_at: %w", err)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, kprobeLoadError("load resolver collection", err)
	}
	t := &ResolverTracer{coll: coll, counters: coll.Maps["resolver_counters"]}
	targetMap := coll.Maps["resolver_target_pid"]
	if targetMap == nil || t.counters == nil {
		t.Close()
		return nil, errors.New("resolver maps missing")
	}
	tf, err := resolveTarget(TargetPID(pid))
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set resolver_target_pid: %w", err)
	}
	if t.rb, err = ringbuf.NewReader(coll.Maps["resolver_events"]); err != nil {
		t.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	t.rb.SetDeadline(time.Now().Add(resolverPoll))

	// attach takes the sites of one file, all of them or none.
	attach := func(path string, sites ...uprobeSite) error {
		ex, err := link.OpenExecutable(path)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		var progs []string
		for _, s := range sites {
			progs = append(progs, s.prog)
		}
		u := newUprobeLinker(spec, coll, ex, pid, progs...)
		t.uprobes = append(t.uprobes, u)
		first := len(t.links)
		for _, s := range sites {
			l, err := u.attach(s)
			if err != nil {
				for _, l := range t.links[first:] {
					_ = l.Close()
				}
				t.links = t.links[:first]
				return uprobeAttachError("attach "+s.String(), err)
			}
			t.links = append(t.links, l)
		}
		return nil
	}
	if libcErr == nil {
		// The return first: a call between the two attaches is not seen.
		libcErr = attach(libc, uprobeSite{sym: "getaddrinfo", prog: "uretprobe_getaddrinfo", ret: true},
			uprobeSite{sym: "getaddrinfo", prog: "uprobe_getaddrinfo"})
		if t.LibC = libcErr == nil; !t.LibC {
			t.gaps = append(t.gaps, "no name resolved through libc: "+libcErr.Error())
		}
	}
	if goErr == nil {
		goErr = attach(exe, uprobeSite{sym: goDialSymbol, off: dialAt, prog: "uprobe_go_dial_single"})
		t.Go = goErr == nil
	}
	if goErr != nil && !errors.Is(goErr, errNoGoDialer) {
		t.gaps = append(t.gaps, "no name a Go dialer was given: "+goErr.Error())
	}
	if !t.LibC && !t.Go {
		t.Close()
		if libcErr != nil && goErr != nil && !errors.Is(goErr, errNoGoDialer) {
			return nil, goErr // a Go program: its own reason is the one that counts
		}
		return nil, libcErr
	}
	return t, nil
}

var errNoGoDialer = errors.New("not a Go program, or one with no net.Dialer")

// goDialSite is the file offset of goDialSymbol in a Go program, and where its
// dialer keeps the network. errNoGoDialer when it is not one, or never dials:
// the linker leaves the function out of a program that does not reach it.
func goDialSite(path string) (off, networkAt uint64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, targetReadError("open the target's executable", err)
	}
	defer f.Close()
	mod, err := symbol.OpenModule(f, path)
	if err != nil {
		return 0, 0, fmt.Errorf("parse %s: %w", path, err)
	}
	if !mod.IsGo() {
		return 0, 0, errNoGoDialer
	}
	vaddr, _, ok := mod.FuncStart(goDialSymbol)
	if !ok {
		return 0, 0, errNoGoDialer
	}
	if off, ok = mod.FileOffset(vaddr); !ok {
		return 0, 0, fmt.Errorf("%s at %#x is in no file-backed segment of %s", goDialSymbol, vaddr, path)
	}
	version := ""
	if bi, err := buildinfo.Read(f); err == nil {
		version = bi.GoVersion
	}
	networkAt, err = goNetworkOffset(version, runtime.GOARCH)
	return off, networkAt, err
}

// AttachMode is the path the uprobes took (#218).
func (t *ResolverTracer) AttachMode() string {
	if t == nil {
		return ""
	}
	var multi, perf bool
	for _, u := range t.uprobes {
		multi, perf = multi || u.viaMulti, perf || u.viaPerf
	}
	return uprobeAttachMode(multi, perf)
}

// CoverageGaps is what the probe attached without, nil when it has everything
// the target has.
func (t *ResolverTracer) CoverageGaps() []string {
	if t == nil {
		return nil
	}
	return t.gaps
}

// ErrResolverIdle is ReadRaw's answer when the ring is empty and was for a
// poll: everything recorded before the call has been returned.
var ErrResolverIdle = os.ErrDeadlineExceeded

// ReadRaw reads the next record into rec, reusing its buffer. It returns
// ErrResolverIdle about every 50ms while there is none, and io.EOF once
// interrupted.
func (t *ResolverTracer) ReadRaw(rec *ringbuf.Record) error {
	if t == nil || t.rb == nil {
		return errors.New("tracer not initialized")
	}
	err := t.rb.ReadInto(rec)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.rb.SetDeadline(time.Now().Add(resolverPoll))
		return ErrResolverIdle
	}
	if errors.Is(err, ringbuf.ErrClosed) {
		return io.EOF
	}
	return err
}

// Counts sums the program's own counters over the CPUs.
func (t *ResolverTracer) Counts() (ResolverCounts, error) {
	var out ResolverCounts
	if t == nil || t.counters == nil {
		return out, errors.New("tracer not initialized")
	}
	var per []ResolverCounts
	if err := t.counters.Lookup(uint32(0), &per); err != nil {
		return out, err
	}
	for _, c := range per {
		out.RingLost += c.RingLost
		out.DialUnknown += c.DialUnknown
	}
	return out, nil
}

// Interrupt ends a blocked ReadRaw, and every later one, with io.EOF. It
// releases nothing: Close, once the reader has returned, does that.
func (t *ResolverTracer) Interrupt() {
	if t != nil && t.rb != nil {
		_ = t.rb.Close()
	}
}

func (t *ResolverTracer) Close() error {
	if t == nil {
		return nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	for _, u := range t.uprobes {
		u.close()
	}
	if t.rb != nil {
		_ = t.rb.Close()
	}
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}

var (
	resolverRingBytes uint32 // the ring's size, when not 0
	resolverGoShift   uint64
)

// ShrinkResolverRingForSelftest makes the next tracer's ring one page, which
// its reader reads only every resolverPoll, until the returned function is
// called.
func ShrinkResolverRingForSelftest() func() {
	resolverRingBytes = uint32(os.Getpagesize())
	return func() { resolverRingBytes = 0 }
}

// MislayGoDialerForSelftest makes the next tracer look for a Go dialer's network
// a word past where it is, as a Go version with another net.Dialer would.
func MislayGoDialerForSelftest() func() {
	resolverGoShift = 8
	return func() { resolverGoShift = 0 }
}
