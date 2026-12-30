//go:build linux && ebpf

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// procRecordSize is the on-wire size of struct proc_event in programs/proc.bpf.c
// (#60, #241).
const procRecordSize = 240

// ProcRecord is the 1:1 layout of struct proc_event. binary.LittleEndian parses
// it directly from the ring buffer. The pads mirror the C struct's alignment.
type ProcRecord struct {
	TsNs     uint64
	Kind     uint32
	PID      int32
	PPID     int32
	Pad      uint32
	Comm     [16]byte
	Filename [128]byte
	// An exit (#241).
	TGID     int32
	ExitCode int32 // the wait-status encoding
	Flags    uint32
	OOMAdj   int32
	TermNs   uint64
	// An OOM victim, in kB, where Flags says the kernel gave them (6.9+).
	TotalVM  uint64
	AnonRSS  uint64
	FileRSS  uint64
	ShmemRSS uint64
	PgTables uint64
	UID      uint32
	Pad2     uint32
}

// deriveGroupDead makes the next proc tracers derive the last thread of a
// process from signal->live, the pre-6.16 path, on a kernel whose tracepoint
// carries group_dead.
var deriveGroupDead atomic.Bool

// DeriveGroupDeadForSelftest makes every proc and node tracer opened from now
// on take the pre-6.16 path, until restore is called. The selftest's exits and
// nodefail cases are its callers: CI's kernels have the field, so the path older kernels run
// would otherwise go ungraded.
func DeriveGroupDeadForSelftest() (restore func()) {
	deriveGroupDead.Store(true)
	return func() { deriveGroupDead.Store(false) }
}

// ProcTracer loads proc.bpf.o, seeds the tracked-pid set with the target's
// global pid, attaches the sched fork/exec/exit tracepoints, and exposes Next()
// to deliver parsed lifecycle records.
type ProcTracer struct {
	coll  *ebpf.Collection
	links []link.Link
	rb    *ringbuf.Reader
	// Missing says, for each tracepoint that did not attach, what the probe
	// does not see and why. Each one is a gap (#210).
	Missing []string
	// TargetTGID is the target's pid as the kernel numbers it globally, the
	// numbering the records carry. 0 for a command's tree.
	TargetTGID int32
	// lost is proc_lost, kept apart from coll: Close clears coll while a
	// reader of the counts may still run, and a closed map's lookup fails.
	lost *ebpf.Map
}

func OpenProcTracer(pid int) (*ProcTracer, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	return openProcTracer(pid, nil, nil)
}

// OpenProcTracerTree follows a command's tree (#226): every task in cgroup,
// the cgroup ptop started the command in. It is empty when the tracer opens,
// so nothing is seeded: a task joins the tracked set at its first fork, exec
// or exit inside the cgroup.
func OpenProcTracerTree(cgroup string) (*ProcTracer, error) {
	rt, err := resolveTarget(TargetCgroup(cgroup))
	if err != nil {
		return nil, err
	}
	return openProcTracer(0, &rt, nil)
}

// OpenProcTracerTracking follows a command's tree in the kernel (#226): the
// tree is m, which this probe keeps and every other probe filters on. It is
// empty until the command's exec, which m's launch picks out.
func OpenProcTracerTracking(m *TreeMembers) (*ProcTracer, error) {
	if m == nil {
		return nil, errors.New("no tree to follow")
	}
	return openProcTracer(0, nil, m)
}

// A command's tree forks in storms: a build's configure step runs hundreds of
// processes a second, three records each. The pid scope's ring and set stay
// as they were.
const (
	procTreeRingBytes  = 4 << 20 // ~17,000 records
	procTreeTrackedMax = 16384
)

func openProcTracer(pid int, tree *resolvedTarget, members *TreeMembers) (*ProcTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	// Every event here is one the lineage can run without (see the attach
	// below), so a layout this kernel refuses is a gap, not a failure.
	spec, refusedTP, err := loadCollectionSpec(procBPFObj, "proc",
		"handle_fork", "handle_exec", "handle_exit", "handle_signal", "handle_oom")
	if err != nil {
		return nil, err
	}
	if deriveGroupDead.Load() {
		v := spec.Variables["derive_group_dead"]
		if v == nil {
			return nil, errors.New("derive_group_dead missing from the proc object")
		}
		if err := v.Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("set derive_group_dead: %w", err)
		}
	}
	if tree != nil {
		v := spec.Variables["in_cgroup"]
		if v == nil {
			return nil, errors.New("in_cgroup missing from the proc object")
		}
		if err := v.Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("set in_cgroup: %w", err)
		}
		for name, n := range map[string]uint32{"proc_events": procTreeRingBytes, "proc_tracked": procTreeTrackedMax} {
			m := spec.Maps[name]
			if m == nil {
				return nil, fmt.Errorf("%s missing from the proc object", name)
			}
			m.MaxEntries = n
		}
	}
	var opts ebpf.CollectionOptions
	if members != nil {
		v := spec.Variables["tree_tracking"]
		if v == nil {
			return nil, errors.New("tree_tracking missing from the proc object")
		}
		if err := v.Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("set tree_tracking: %w", err)
		}
		m := spec.Maps["proc_events"]
		if m == nil {
			return nil, errors.New("proc_events missing from the proc object")
		}
		m.MaxEntries = procTreeRingBytes
		if err := replaceMap(spec, "proc_tracked", members.members, &opts); err != nil {
			return nil, err
		}
		if err := replaceMap(spec, "proc_tree_arm", members.arm, &opts); err != nil {
			return nil, err
		}
	} else {
		// The census is the tree's alone, and an iterator loads against the
		// kernel's BTF: nothing else needs it loaded.
		delete(spec.Programs, "tree_census")
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		// The exit status is read through CO-RE (#241), which needs the
		// kernel's BTF.
		if _, berr := btf.LoadKernelSpec(); berr != nil {
			return nil, fmt.Errorf("load proc collection: %w (the exit status is read through the kernel's BTF, which could not be loaded: %v)", err, berr)
		}
		return nil, fmt.Errorf("load proc collection: %w", err)
	}
	t := &ProcTracer{coll: coll, lost: coll.Maps["proc_lost"]}
	if pid > 0 {
		t.TargetTGID = int32(globalPID(pid))
	}
	// The cgroup goes in before anything attaches, so no program runs with
	// in_cgroup set and an empty slot. An empty slot matches nothing anyway.
	if tree != nil {
		if err := writeTargetCgroup(coll.Maps[targetCgroupMap], *tree); err != nil {
			t.Close()
			return nil, err
		}
	}

	trackedMap := coll.Maps["proc_tracked"]
	if trackedMap == nil {
		t.Close()
		return nil, errors.New("proc_tracked map missing")
	}

	// Attach tolerantly. The lineage runs on whichever sched events attached,
	// and fails only if none did. The grace window and the OOM victim (#241)
	// are additions to it. Each event that did not attach, refused by its
	// layout (#210) or by the attach, is a gap: what it would have seen reads
	// as nothing happening.
	attach := func(group, name, prog, loses string) {
		err := func() error {
			if why, ok := refusedTP[prog]; ok {
				return errors.New("refused: " + why)
			}
			p := coll.Programs[prog]
			if p == nil {
				return fmt.Errorf("program %s missing", prog)
			}
			l, err := link.Tracepoint(group, name, p, nil)
			if err != nil {
				return err
			}
			t.links = append(t.links, l)
			return nil
		}()
		if err != nil {
			t.Missing = append(t.Missing, fmt.Sprintf("%s:%s not attached, so %s (%v)", group, name, loses, err))
		}
	}
	attach("sched", "sched_process_fork", "handle_fork", "no fork is seen and no child is tracked from one")
	attach("sched", "sched_process_exec", "handle_exec", "no exec is seen")
	attach("sched", "sched_process_exit", "handle_exit", "no exit is seen")
	if len(t.links) == 0 {
		t.Close()
		return nil, fmt.Errorf("attach sched process tracepoints: none attached: %s", strings.Join(t.Missing, "; "))
	}
	attach("signal", "signal_generate", "handle_signal", "no grace window is measured")
	attach("oom", "mark_victim", "handle_oom", "no OOM victim is named")

	// Seed the tracked set AFTER the attach: a thread or child created in
	// between is then either forked from a seeded task, and tracked by the
	// program, or already in /proc when the seed reads it. A command's tree
	// has nothing to seed yet.
	if pid > 0 {
		if err := seedTracked(trackedMap, pid); err != nil {
			t.Close()
			return nil, err
		}
	}

	evMap := coll.Maps["proc_events"]
	if evMap == nil {
		t.Close()
		return nil, errors.New("proc_events ringbuf missing")
	}
	rb, err := ringbuf.NewReader(evMap)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("proc ringbuf reader: %w", err)
	}
	t.rb = rb

	return t, nil
}

// Next blocks until the next lifecycle record arrives. Returns io.EOF once the
// tracer is closed. A short/garbled record is reported as an error but does not
// close the stream — the caller keeps reading.
func (t *ProcTracer) Next() (ProcRecord, error) {
	var rec ProcRecord
	if t == nil || t.rb == nil {
		return rec, io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	r, err := t.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return rec, io.EOF
		}
		return rec, err
	}
	if len(r.RawSample) < procRecordSize {
		return rec, fmt.Errorf("short proc event: %d bytes", len(r.RawSample))
	}
	if err := binary.Read(bytes.NewReader(r.RawSample), binary.LittleEndian, &rec); err != nil {
		return rec, fmt.Errorf("decode proc event: %w", err)
	}
	return rec, nil
}

// ProcLost is what the proc program could not record since the attach
// (#226): records the ring had no room for, and tasks the tracked set had no
// room for. Cumulative.
type ProcLost struct {
	Ring      uint64
	Untracked uint64
}

// Lost reads proc_lost, summed over the CPUs.
func (t *ProcTracer) Lost() (ProcLost, error) {
	var out ProcLost
	if t == nil || t.lost == nil {
		return out, errors.New("proc_lost map missing")
	}
	m := t.lost
	for slot, dst := range []*uint64{&out.Ring, &out.Untracked} {
		var per []uint64
		if err := m.Lookup(uint32(slot), &per); err != nil {
			return out, fmt.Errorf("read proc_lost: %w", err)
		}
		for _, n := range per {
			*dst += n
		}
	}
	return out, nil
}

// TreeCensus counts the processes of a command's tree followed in the kernel
// that run now (#226): each live process whose leader is a member. Read when
// the command has exited, they are what outlived it.
func (t *ProcTracer) TreeCensus() (int, error) {
	if t == nil || t.coll == nil {
		return 0, errors.New("proc tracer not initialized")
	}
	prog := t.coll.Programs["tree_census"]
	if prog == nil {
		return 0, errors.New("no census: the tree is not followed in the kernel")
	}
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return 0, fmt.Errorf("attach the tree's census: %w", err)
	}
	defer it.Close()
	r, err := it.Open()
	if err != nil {
		return 0, fmt.Errorf("run the tree's census: %w", err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		return 0, fmt.Errorf("read the tree's census: %w", err)
	}
	return len(b) / 4, nil
}

func (t *ProcTracer) Close() error {
	if t == nil {
		return nil
	}
	if t.rb != nil {
		_ = t.rb.Close() // and kept: its reader may be between two records
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}

// seedTracked puts the target and every task of its subtree that exists now
// in proc_tracked: its threads, and its children's, down the tree. Seeding
// the target's pid alone missed a fork from any thread but the first, and a
// Go program forks from whichever thread runs the call (#241). The pids are
// read from ptop's /proc, the numbering the target's own seed has always used.
func seedTracked(m *ebpf.Map, pid int) error {
	var present uint8 = 1
	gpid := uint32(globalPID(pid))
	if err := m.Update(&gpid, &present, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("seed proc_tracked: %w", err)
	}
	seen := map[int]bool{}
	queue := []int{pid}
	for len(queue) > 0 && len(seen) < procTrackedSeedMax {
		p := queue[0]
		queue = queue[1:]
		if seen[p] {
			continue
		}
		seen[p] = true
		tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", p))
		if err != nil {
			continue // gone since
		}
		for _, d := range tasks {
			tid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			if tid != pid {
				id := uint32(tid)
				if err := m.Update(&id, &present, ebpf.UpdateAny); err != nil {
					return fmt.Errorf("seed proc_tracked: %w", err)
				}
			}
			// Needs CONFIG_PROC_CHILDREN; without it the children are found
			// when they fork, as before.
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/children", p, tid))
			if err != nil {
				continue
			}
			for _, f := range strings.Fields(string(b)) {
				if c, err := strconv.Atoi(f); err == nil {
					queue = append(queue, c)
				}
			}
		}
	}
	return nil
}

// procTrackedSeedMax bounds the processes the seed walks, under the map's
// 4096 entries, so a vast subtree leaves room for the tasks it creates.
const procTrackedSeedMax = 1024
