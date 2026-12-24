//go:build linux && ebpf

package bpf

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// heapStackDepth mirrors HEAP_STACK_DEPTH in programs/heap.bpf.c — the user
// stack depth captured per call site.
const heapStackDepth = 32

// Op codes — mirror the OP_* defines in programs/heap.bpf.c.
const (
	HeapOpMalloc  uint32 = 0
	HeapOpCalloc  uint32 = 1
	HeapOpRealloc uint32 = 2
	HeapOpFree    uint32 = 3
)

// HeapFlagLarge mirrors HEAP_FLAG_LARGE: the allocation is ≥ 128KB.
const HeapFlagLarge uint32 = 1

// HeapEvent is the 1:1 layout of struct heap_event in programs/heap.bpf.c.
// Fixed 48 bytes; binary.LittleEndian.Read parses it from the ring buffer.
type HeapEvent struct {
	TsNs       uint64
	Size       uint64
	Addr       uint64
	LifetimeNs uint64
	StackID    int32
	Op         uint32
	Flags      uint32
	TGID       uint32
}

// allocInfo mirrors struct alloc_info — the per-pointer live record iterated
// during the leak scan.
type allocInfo struct {
	Size    uint64
	TsNs    uint64
	StackID int32
	_       uint32
	Copy    uint64
}

// HeapCallSiteRaw mirrors struct callsite_stat — the kernel-maintained
// per-call-site aggregate. live_bytes/live_count are signed (a free decrements
// them); the collector clamps to ≥ 0 defensively.
type HeapCallSiteRaw struct {
	LiveBytes     int64
	LiveCount     int64
	AllocCount    uint64
	LifetimeSumNs uint64
	LifetimeCount uint64
	LargeCount    uint64
}

// HeapLeak is one live allocation whose age exceeds the leak threshold.
type HeapLeak struct {
	Size    uint64
	StackID int32
	AgeNs   uint64
	Copy    uint64 // its stack's copy (#221), 0 for none
}

// maxLeakScan bounds the per-pointer iteration so a pathological live set can't
// stall the publish loop. Equals heap_allocs' max_entries.
const maxLeakScan = 1 << 17

// HeapTracer loads heap.bpf.o, attaches uprobes/uretprobes on the target's
// libc allocator, opens the event ring buffer, and exposes the per-call-site
// aggregate, the leak scan, and stack resolution.
type HeapTracer struct {
	coll        *ebpf.Collection
	links       []link.Link
	rb          *ringbuf.Reader
	allocsMap   *ebpf.Map
	callsiteMap *ebpf.Map
	stacksMap   *ebpf.Map
	costMap     *ebpf.Map // probe_cost (#154)
	copiesMap   *ebpf.Map // heap_copies (#221)
	copies      *StackCopies
	uprobes     *uprobeLinker

	libcLo, libcHi uint64 // target VA range of the mapped libc
}

// AttachMode is the path the uprobes took (#218): UprobeAttachMulti,
// UprobeAttachPerf, or UprobeAttachMixed.
func (t *HeapTracer) AttachMode() string {
	if t == nil {
		return ""
	}
	return t.uprobes.mode()
}

func OpenHeapTracer(pid int) (*HeapTracer, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	libcPath, lo, hi, err := resolveLibc(pid)
	if err != nil {
		return nil, targetReadError(fmt.Sprintf("locate libc in pid %d", pid), err)
	}

	spec, _, err := loadCollectionSpec(heapBPFObj, "heap")
	if err != nil {
		return nil, err
	}
	copies, err := prepareStackCopies(spec, TargetPID(pid), true)
	if err != nil {
		return nil, fmt.Errorf("heap: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, kprobeLoadError("load heap collection", err)
	}
	t := &HeapTracer{coll: coll, libcLo: lo, libcHi: hi}

	targetMap := coll.Maps["heap_target_pid"]
	if targetMap == nil {
		t.Close()
		return nil, errors.New("heap_target_pid map missing")
	}
	tf, err := resolveTarget(TargetPID(pid))
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set heap_target_pid: %w", err)
	}

	t.allocsMap = coll.Maps["heap_allocs"]
	t.callsiteMap = coll.Maps["heap_callsite_live"]
	t.stacksMap = coll.Maps["heap_stacks"]
	t.costMap = coll.Maps["probe_cost"]
	t.copiesMap = coll.Maps["heap_copies"]
	if t.allocsMap == nil || t.callsiteMap == nil || t.stacksMap == nil || t.copiesMap == nil {
		t.Close()
		return nil, errors.New("heap maps missing")
	}
	if t.copies, err = openStackCopies(coll, copies); err != nil {
		t.Close()
		return nil, fmt.Errorf("heap: %w", err)
	}

	ex, err := link.OpenExecutable(libcPath)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("open libc %s: %w", libcPath, err)
	}

	// Scope the uprobes to the target process so siblings sharing libc don't
	// fire them; the in-kernel pid-namespace filter is defense-in-depth.
	probes := []uprobeSite{
		{sym: "malloc", prog: "uprobe_malloc"},
		{sym: "malloc", prog: "uretprobe_malloc", ret: true},
		{sym: "calloc", prog: "uprobe_calloc"},
		{sym: "calloc", prog: "uretprobe_calloc", ret: true},
		{sym: "realloc", prog: "uprobe_realloc"},
		{sym: "realloc", prog: "uretprobe_realloc", ret: true},
		{sym: "free", prog: "uprobe_free"},
	}
	var names []string
	for _, p := range probes {
		names = append(names, p.prog)
	}
	t.uprobes = newUprobeLinker(spec, coll, ex, pid, names...)
	var mallocEntry, mallocRet bool
	// Keep the first malloc failure: the loop tolerates a missing symbol, so by
	// the time the verdict is known the error that explains it is long gone.
	var mallocErr error
	for _, p := range probes {
		l, err := t.uprobes.attach(p)
		if err != nil {
			// Tolerate a missing symbol (rare for libc); malloc is required.
			fmt.Fprintf(os.Stderr, "warning: heap uprobe %s (%s): %v\n", p.sym, p.prog, err)
			if p.sym == "malloc" && mallocErr == nil {
				mallocErr = err
			}
			continue
		}
		t.links = append(t.links, l)
		if p.sym == "malloc" {
			if p.ret {
				mallocRet = true
			} else {
				mallocEntry = true
			}
		}
	}
	if !mallocEntry || !mallocRet {
		t.Close()
		return nil, uprobeAttachError("could not attach malloc uprobes on "+libcPath, mallocErr)
	}

	eventsMap := coll.Maps["heap_events"]
	if eventsMap == nil {
		t.Close()
		return nil, errors.New("heap_events ringbuf missing")
	}
	rb, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	t.rb = rb

	return t, nil
}

// Next blocks until the next heap event arrives. Returns io.EOF when the
// tracer is closed.
func (t *HeapTracer) Next() (HeapEvent, error) {
	var ev HeapEvent
	if t == nil || t.rb == nil {
		return ev, errors.New("tracer not initialized")
	}
	rec, err := t.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return ev, io.EOF
		}
		return ev, err
	}
	if len(rec.RawSample) < 48 {
		return ev, fmt.Errorf("short event: %d bytes", len(rec.RawSample))
	}
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode event: %w", err)
	}
	return ev, nil
}

// LiveCallSites snapshots heap_callsite_live: stack_id → running aggregate.
func (t *HeapTracer) LiveCallSites() (map[int32]HeapCallSiteRaw, error) {
	if t == nil || t.callsiteMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	out := make(map[int32]HeapCallSiteRaw, 64)
	var k int32
	var v HeapCallSiteRaw
	iter := t.callsiteMap.Iterate()
	for iter.Next(&k, &v) {
		out[k] = v
	}
	return out, iter.Err()
}

// LeakScan walks heap_allocs and returns every live allocation whose age
// exceeds thresholdNs. Bounded by maxLeakScan to cap the work per tick.
func (t *HeapTracer) LeakScan(thresholdNs uint64) ([]HeapLeak, error) {
	if t == nil || t.allocsMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	now, err := monotonicNs()
	if err != nil {
		return nil, err
	}
	var leaks []HeapLeak
	var ptr uint64
	var ai allocInfo
	iter := t.allocsMap.Iterate()
	scanned := 0
	for iter.Next(&ptr, &ai) {
		scanned++
		if scanned > maxLeakScan {
			break
		}
		if now < ai.TsNs {
			continue
		}
		age := now - ai.TsNs
		if age > thresholdNs {
			leaks = append(leaks, HeapLeak{Size: ai.Size, StackID: ai.StackID, AgeNs: age, Copy: ai.Copy})
		}
	}
	return leaks, iter.Err()
}

// Copies is the allocations' copied stacks (#221): Aux is the size asked for.
func (t *HeapTracer) Copies() *StackCopies {
	if t == nil {
		return nil
	}
	return t.copies
}

// CopiedAllocs reads heap_copies: the copied allocations still live, and those
// freed since the last ForgetCopied.
func (t *HeapTracer) CopiedAllocs() (map[uint64]CopiedAlloc, error) {
	if t == nil || t.copiesMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	return dumpMap[uint64, CopiedAlloc](t.copiesMap)
}

// ForgetCopied drops copied allocations from the kernel's set. The free of one
// that was still live then stamps nothing.
func (t *HeapTracer) ForgetCopied(ids []uint64) {
	if t == nil || t.copiesMap == nil {
		return
	}
	forgetKeys(t.copiesMap, ids)
}

// ResolveStack returns the user-stack frames captured for stackID (leaf first),
// trailing zero slots trimmed. A negative id (capture failed) yields nil.
func (t *HeapTracer) ResolveStack(stackID int32) ([]uint64, error) {
	if stackID < 0 {
		return nil, nil
	}
	if t == nil || t.stacksMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	var frames [heapStackDepth]uint64
	if err := t.stacksMap.Lookup(uint32(stackID), &frames); err != nil {
		return nil, err
	}
	n := len(frames)
	for n > 0 && frames[n-1] == 0 {
		n--
	}
	return frames[:n], nil
}

// LibcRange returns the target VA range of the mapped libc, used to skip libc
// frames when picking the application call site.
func (t *HeapTracer) LibcRange() (lo, hi uint64) {
	if t == nil {
		return 0, 0
	}
	return t.libcLo, t.libcHi
}

func (t *HeapTracer) Close() error {
	if t == nil {
		return nil
	}
	t.copies.close()
	if t.rb != nil {
		_ = t.rb.Close()
		t.rb = nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	t.uprobes.close()
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
		t.allocsMap = nil
		t.callsiteMap = nil
		t.stacksMap = nil
	}
	return nil
}

// monotonicNs reads CLOCK_MONOTONIC in nanoseconds — the same clock
// bpf_ktime_get_ns() stamps allocations with, so ages compare directly.
func monotonicNs() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec), nil
}

// resolveLibc finds the libc mapped into pid and returns the file path to
// attach uprobes against plus the [lo,hi) virtual address range of its
// mappings. Returns an error when no libc is mapped (static / Go binaries) —
// the caller then leaves the heap collector inactive.
func resolveLibc(pid int) (path string, lo, hi uint64, err error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", 0, 0, fmt.Errorf("open maps of %d: %w", pid, err)
	}
	defer f.Close()

	var libcPath string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		// Format: "<lo>-<hi> perms offset dev inode   pathname"
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		p := strings.Join(fields[5:], " ")
		if !isLibc(filepath.Base(p)) {
			continue
		}
		if libcPath == "" {
			libcPath = p
		} else if p != libcPath {
			continue // a different libc-ish file; stick with the first
		}
		dash := strings.IndexByte(fields[0], '-')
		if dash < 0 {
			continue
		}
		start, e1 := strconv.ParseUint(fields[0][:dash], 16, 64)
		end, e2 := strconv.ParseUint(fields[0][dash+1:], 16, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		if lo == 0 || start < lo {
			lo = start
		}
		if end > hi {
			hi = end
		}
	}
	if err := sc.Err(); err != nil {
		return "", 0, 0, err
	}
	if libcPath == "" {
		return "", 0, 0, errors.New("no libc mapped (static or non-libc binary)")
	}

	// Prefer the file as seen from the target's mount namespace so the symbol
	// offsets match the running libc exactly; fall back to the bare path.
	rooted := fmt.Sprintf("/proc/%d/root%s", pid, libcPath)
	if _, e := os.Stat(rooted); e == nil {
		return rooted, lo, hi, nil
	}
	return libcPath, lo, hi, nil
}

// isLibc matches the basename of a glibc or musl C library mapping.
func isLibc(base string) bool {
	return strings.HasPrefix(base, "libc.so") ||
		strings.HasPrefix(base, "libc-") ||
		strings.Contains(base, "musl")
}

// Cost is the probe's hits since it attached and the program time of the ones
// it timed (#154): the measured half of the cost estimate.
func (t *HeapTracer) Cost() (ProbeCostCounters, error) {
	if t == nil || t.costMap == nil {
		return ProbeCostCounters{}, errors.New("tracer not initialized")
	}
	var key uint32
	perCPU := make([]ProbeCostCounters, ebpf.MustPossibleCPU())
	if err := t.costMap.Lookup(&key, &perCPU); err != nil {
		return ProbeCostCounters{}, err
	}
	return sumProbeCost(perCPU), nil
}

// InterruptNext ends a blocked Next with io.EOF and every later one too, and
// leaves the rest of the tracer to Close. Safe while Next runs on another
// goroutine: the ring buffer reader's Close is what interrupts its Read.
func (t *HeapTracer) InterruptNext() {
	if t != nil && t.rb != nil {
		_ = t.rb.Close()
	}
}
