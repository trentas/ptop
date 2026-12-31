//go:build linux && ebpf

package bpf

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// DBTracer loads db.bpf.o: the statements a database server runs (#213).
type DBTracer struct {
	coll     *ebpf.Collection
	links    []link.Link // the uprobes', and the threads' exits
	switches []link.Link // what a statement waits on: detached alone
	uprobes  *uprobeLinker
	rb       *ringbuf.Reader
	cost     [2]*ebpf.Map

	Server DBServer
	// Children: the target is a postmaster, and its children run the statements.
	Children bool
	// Others is the other servers' programs in the target, which the probe is not on.
	Others []string
	// NoWaits is why nothing is seen of what the statements wait on, nil where it is.
	NoWaits error
}

const dbPoll = 50 * time.Millisecond

// OpenDBTracer attaches to the database server that t is, or has in it. An error that is
// ErrNoDatabase says what it has instead.
func OpenDBTracer(t Target) (*DBTracer, error) {
	pids := []int{t.PID}
	if t.IsTree() {
		return nil, dbUnsupported("the command's tree is followed in the kernel, which names no process to find a server in")
	}
	if t.IsCgroup() {
		dir, _, err := ResolveCgroupSpec(t.Cgroup)
		if err != nil {
			return nil, err
		}
		if pids, err = cgroupPIDs(dir); err != nil {
			return nil, err
		}
	}
	pid, server, others, err := findDBServer(pids)
	if err != nil {
		return nil, err
	}
	if err := refuseCompatTarget(pid, "db"); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	spec, _, err := loadCollectionSpec(dbBPFObj, "db")
	if err != nil {
		return nil, err
	}
	d := &DBTracer{Server: *server, Others: others}
	d.Children = !t.IsCgroup() && server.Engine == DBEnginePostgreSQL && !sameProgram(pid, parentOf(pid))
	wake := uint64(spec.Maps["db_events"].MaxEntries / 4)
	if dbRingBytes != 0 {
		spec.Maps["db_events"].MaxEntries, wake = dbRingBytes, math.MaxUint64
	}
	children := uint32(0)
	if d.Children {
		children = 1
	}
	for name, v := range map[string]any{"wake_bytes": wake, "of_children": children, "pg_running": server.pgRunning, "pg_event_from": server.pgEvent} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, fmt.Errorf("db: set %s: %w", name, err)
		}
	}
	if errors.Is(features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs), ebpf.ErrNotSupported) {
		d.NoWaits = ErrKernelTooOld // before 5.15, as offcpu
		delete(spec.Programs, "handle_db_switch")
	}
	if d.coll, err = newTargetCollection(spec, t, ebpf.CollectionOptions{}); err != nil {
		return nil, kprobeLoadError("load db collection", err)
	}
	fail := func(err error) (*DBTracer, error) { _ = d.Close(); return nil, err }
	tf, err := resolveTarget(t)
	if err != nil {
		return fail(err)
	}
	if err := writeTargetFilter(d.coll, d.coll.Maps["db_target_pid"], tf); err != nil {
		return fail(fmt.Errorf("set db_target_pid: %w", err))
	}
	d.cost = [2]*ebpf.Map{d.coll.Maps["probe_cost"], d.coll.Maps["db_switch_cost"]}
	if d.rb, err = ringbuf.NewReader(d.coll.Maps["db_events"]); err != nil {
		return fail(fmt.Errorf("ringbuf reader: %w", err))
	}
	d.rb.SetDeadline(time.Now().Add(dbPoll))

	// The switches first: a statement's waits are all seen, or it is not.
	exit, err := link.Tracepoint("sched", "sched_process_exit", d.coll.Programs["handle_db_exit"], nil)
	if err != nil {
		return fail(fmt.Errorf("attach sched_process_exit: %w", err))
	}
	d.links = append(d.links, exit)
	if d.NoWaits == nil {
		sw, err := link.Tracepoint("sched", "sched_switch", d.coll.Programs["handle_db_switch"], nil)
		if err != nil {
			return fail(fmt.Errorf("attach sched_switch: %w", err))
		}
		d.switches = append(d.switches, sw)
	}
	only := pid
	if d.Children || t.IsCgroup() {
		only = 0 // every process of this program, and the filter
	}
	var sites []uprobeSite
	for _, s := range server.sites {
		sites = append(sites, uprobeSite{sym: s.sym, off: s.off, prog: s.prog, ret: s.ret})
	}
	u, links, err := attachUprobeSites(spec, d.coll, fmt.Sprintf("/proc/%d/exe", pid), only, sites...)
	d.uprobes = u
	d.links = append(d.links, links...)
	if err != nil {
		return fail(err)
	}
	return d, nil
}

// findDBServer is the first server among pids, and what else is there.
func findDBServer(pids []int) (int, *DBServer, []string, error) {
	type program struct{ dev, ino uint64 }
	seen := map[program]bool{}
	var pid int
	var server *DBServer
	var others []string
	var first error
	for _, p := range pids {
		path := fmt.Sprintf("/proc/%d/exe", p)
		f, err := os.Open(path)
		if err != nil {
			if first == nil && !errors.Is(err, os.ErrNotExist) {
				first = targetReadError("open the target's executable", err)
			}
			continue
		}
		var is program
		if st, err := f.Stat(); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				is = program{uint64(s.Dev), s.Ino}
			}
		}
		if seen[is] {
			f.Close()
			continue
		}
		seen[is] = true
		s, err := OpenDBServer(f, func(vaddr uint64, n int) ([]byte, error) { return readVariable(p, f, vaddr, n) })
		f.Close()
		switch {
		case err == nil && server == nil:
			pid, server = p, s
		case err == nil:
			others = append(others, s.Engine+" "+s.Version)
		case err == ErrNoDatabase:
		case errors.Is(err, ErrNoDatabase):
			others = append(others, err.Error())
		case first == nil:
			first = err
		}
	}
	switch {
	case server != nil:
		return pid, server, others, nil
	case len(others) > 0:
		return 0, nil, nil, dbUnsupported(strings.Join(others, "; "))
	case first != nil:
		return 0, nil, nil, first
	}
	return 0, nil, nil, ErrNoDatabase
}

// readVariable reads a variable of a running program's, by its address in the file.
func readVariable(pid int, r io.ReaderAt, vaddr uint64, n int) ([]byte, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, targetReadError("read the target's mappings", err)
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return nil, err
	}
	for l := range strings.Lines(string(maps)) {
		f5 := strings.Fields(l)
		if len(f5) < 6 || !strings.HasSuffix(strings.TrimSpace(l), exe) {
			continue
		}
		lo, _, _ := strings.Cut(f5[0], "-")
		start, err1 := strconv.ParseUint(lo, 16, 64)
		off, err2 := strconv.ParseUint(f5[2], 16, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		for _, p := range f.Progs {
			if p.Type == elf.PT_LOAD && off >= p.Off&^0xfff && off < p.Off+p.Filesz {
				mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
				if err != nil {
					return nil, targetReadError("read the target's memory", err)
				}
				defer mem.Close()
				b := make([]byte, n)
				_, err = mem.ReadAt(b, int64(vaddr+start-(off-p.Off+p.Vaddr)))
				return b, err
			}
		}
	}
	return nil, errors.New("the program is in none of its process's mappings")
}

// cgroupPIDs is the processes of a cgroup and of those in it, the oldest pids first.
func cgroupPIDs(dir string) ([]int, error) {
	var pids []int
	err := filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
		if err != nil || !e.IsDir() {
			return nil // it went meanwhile
		}
		b, err := os.ReadFile(filepath.Join(path, "cgroup.procs"))
		if err != nil {
			return nil
		}
		for _, f := range strings.Fields(string(b)) {
			if n, err := strconv.Atoi(f); err == nil && n > 0 {
				pids = append(pids, n)
			}
		}
		return nil
	})
	sort.Ints(pids)
	return pids, err
}

func parentOf(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	_, rest, _ := strings.Cut(string(b[strings.LastIndexByte(string(b), ')')+1:]), " ")
	f := strings.Fields(rest)
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

func sameProgram(a, b int) bool {
	x, err1 := os.Stat(fmt.Sprintf("/proc/%d/exe", a))
	y, err2 := os.Stat(fmt.Sprintf("/proc/%d/exe", b))
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// AttachMode is the path the uprobes took (#218).
func (d *DBTracer) AttachMode() string {
	if d == nil || d.uprobes == nil {
		return ""
	}
	return uprobeAttachMode(d.uprobes.viaMulti, d.uprobes.viaPerf)
}

// ErrDBIdle is ReadRaw's answer when the ring is empty and was for a poll.
var ErrDBIdle = os.ErrDeadlineExceeded

// ReadRaw reads the next record into rec. It returns ErrDBIdle about every 50ms while there
// is none, and io.EOF once interrupted.
func (d *DBTracer) ReadRaw(rec *ringbuf.Record) error {
	if d == nil || d.rb == nil {
		return io.EOF
	}
	err := d.rb.ReadInto(rec)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		d.rb.SetDeadline(time.Now().Add(dbPoll))
		return ErrDBIdle
	}
	if errors.Is(err, ringbuf.ErrClosed) {
		return io.EOF
	}
	return err
}

// Counts sums the program's own counters over the CPUs.
func (d *DBTracer) Counts() (DBServerCounts, error) {
	var out DBServerCounts
	var per []DBServerCounts
	if err := d.coll.Maps["db_counters"].Lookup(uint32(0), &per); err != nil {
		return out, err
	}
	for _, c := range per {
		out.RingLost += c.RingLost
		out.ThreadsFull += c.ThreadsFull
		out.NotRun += c.NotRun
		out.Unfinished += c.Unfinished
	}
	return out, nil
}

// Skipped is the runs of its programs that the kernel skipped.
func (d *DBTracer) Skipped() uint64 {
	n := uint64(0)
	colls := []*ebpf.Collection{d.coll}
	if d.uprobes != nil && d.uprobes.multi != nil {
		colls = append(colls, d.uprobes.multi)
	}
	for _, c := range colls {
		for _, p := range c.Programs {
			if st, err := p.Stats(); err == nil {
				n += st.RecursionMisses
			}
		}
	}
	return n
}

// Costs is what the uprobes cost the target so far, and what the switches do. A switch is
// no trap, so it is counted as a return is.
func (d *DBTracer) Costs() (uprobes, switches ProbeCostCounters, err error) {
	var per [2][]ProbeCostCounters
	for i, m := range d.cost {
		if err := m.Lookup(uint32(0), &per[i]); err != nil {
			return uprobes, switches, err
		}
	}
	switches = sumProbeCost(per[1])
	switches.Entries, switches.Returns = 0, switches.Entries
	return sumProbeCost(per[0]), switches, nil
}

// DetachWaits takes the probe off sched_switch: from then on no statement says what it
// waited on.
func (d *DBTracer) DetachWaits() {
	for _, l := range d.switches {
		_ = l.Close()
	}
	d.switches = nil
}

// Interrupt ends a blocked ReadRaw, and every later one, with io.EOF.
func (d *DBTracer) Interrupt() {
	if d != nil && d.rb != nil {
		_ = d.rb.Close()
	}
}

func (d *DBTracer) Close() error {
	if d == nil {
		return nil
	}
	for _, l := range d.links {
		_ = l.Close()
	}
	d.links = nil
	d.DetachWaits()
	d.uprobes.close()
	if d.rb != nil {
		_ = d.rb.Close()
	}
	if d.coll != nil {
		d.coll.Close()
		d.coll = nil
	}
	return nil
}

var dbRingBytes uint32 // the ring's size, when not 0

// ShrinkDBRingForSelftest makes the next tracer's ring one page, which its reader reads only
// every dbPoll, until the returned function is called.
func ShrinkDBRingForSelftest() func() {
	dbRingBytes = uint32(os.Getpagesize())
	return func() { dbRingBytes = 0 }
}
