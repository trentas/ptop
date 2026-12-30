package node

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The machine's own events (#239): what its disks, filesystems and processors
// did wrong, which every pod on it sees the consequences of.

const (
	blockError   = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_BLOCK_IO_ERROR
	fsError      = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_ERROR
	hungTask     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_HUNG_TASK
	machineCheck = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_MACHINE_CHECK
	nodeEvent    = pb.NodeEventKind_NODE_EVENT_KIND_NODE_EVENT
)

// hostClass is one class of them, and the hook and record it comes from. One
// with neither those nor a line of the kernel's log is a class no ptop makes
// yet.
type hostClass struct {
	class pb.NodeHostEventClass
	hook  bpf.NodeHook
	rec   bpf.NodeKind
	needs string // of a kernel, for the hook to attach

	// A class the kernel has to look for: with what, and how that is off.
	detector, off string

	seen bool // by ptop itself
}

func (c hostClass) hooked() bool { return c.rec != 0 }

var hostClasses = []hostClass{
	{class: blockError, hook: bpf.NodeHookBlockError, rec: bpf.NodeBlockError, needs: "it needs Linux 5.18"},
	{class: fsError, hook: bpf.NodeHookFSError, rec: bpf.NodeFSError, needs: "ext4 alone has an event for its errors, and it is not loaded"},
	{class: hungTask, hook: bpf.NodeHookHungTask, rec: bpf.NodeHungTask, needs: "it needs a kernel built with the hung-task detector",
		detector: "hung-task detector", off: "kernel.hung_task_timeout_secs is 0"},
	{class: machineCheck, hook: bpf.NodeHookMachineCheck, rec: bpf.NodeMachineCheck, needs: "x86 alone has them"},
	{class: fsReadonly},
	{class: softLockup, detector: "soft lockup detector", off: "kernel.soft_watchdog or kernel.watchdog_thresh is 0"},
	{class: hardLockup, detector: "hard lockup detector", off: "kernel.nmi_watchdog or kernel.watchdog_thresh is 0"},
	{class: rcuStall, detector: "RCU stall detector", off: "rcupdate.rcu_cpu_stall_suppress is set"},
	{class: storageTimeout},
	{class: clockStep, seen: true},
	{class: linkDown, seen: true},
	{class: linkUp, seen: true},
	{class: unclassified},
}

func hostWhere(ok func(hostClass) bool) (hostClass, bool) {
	i := slices.IndexFunc(hostClasses, func(c hostClass) bool { return c.rec != 0 && ok(c) })
	if i < 0 {
		return hostClass{}, false
	}
	return hostClasses[i], true
}

func hostOfKind(k bpf.NodeKind) (hostClass, bool) {
	return hostWhere(func(c hostClass) bool { return c.rec == k })
}

func hostOfHook(h bpf.NodeHook) (hostClass, bool) {
	return hostWhere(func(c hostClass) bool { return c.hook == h })
}

// machine is the owner of what is no workload's.
var machine = &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_NODE}

// hostCounted is the detail of the machine's own events that are counted.
func hostCounted(a bpf.NodeAggregate, c hostClass, dev *devices) *pb.NodeHostEvent {
	ev := &pb.NodeHostEvent{Class: c.class}
	switch c.class {
	case blockError:
		ev.Device, ev.Operation, ev.Errno = dev.name(a.Host.Device), blockOperation(a.Host.Op), collector.ErrnoName(int(a.Errno))
	case fsError:
		ev.Device, ev.Filesystem = dev.name(a.Host.Device), "ext4"
	case machineCheck:
		ev.Cpu, ev.Bank, ev.Corrected = &a.Host.CPU, &a.Host.Bank, proto.Bool(!a.Host.Uncorrected)
	}
	return ev
}

// blockOperation reads blktrace's letter for an operation.
func blockOperation(op byte) string {
	switch op {
	case 'R':
		return "read"
	case 'W':
		return "write"
	case 'D':
		return "discard"
	case 'F':
		return "flush"
	}
	return "other"
}

// devices names the machine's block devices. An error can be the last thing
// said of one, and is filed when its interval ends: the names are read before,
// each interval.
type devices struct {
	root string // of links from "major:minor"
	mu   sync.Mutex
	was  map[string]string
}

func newDevices() *devices {
	d := &devices{root: "/sys/dev/block"}
	d.refresh()
	return d
}

func (d *devices) refresh() {
	links, _ := os.ReadDir(d.root)
	was := make(map[string]string, len(links))
	for _, l := range links {
		if to, err := os.Readlink(filepath.Join(d.root, l.Name())); err == nil {
			was[l.Name()] = filepath.Base(to)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for id, name := range d.was { // one that has gone since the last time
		if _, ok := was[id]; !ok && !strings.HasPrefix(name, gone) {
			was[id] = gone + name
		}
	}
	d.was = was
}

// gone marks a name that was not there at the last reading. The next one drops
// it.
const gone = "\x00"

func (d *devices) name(n bpf.NodeDevice) string { return d.named(n.String()) }

func (d *devices) named(id string) string {
	if d == nil {
		return id
	}
	if to, err := os.Readlink(filepath.Join(d.root, id)); err == nil {
		return filepath.Base(to)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if name, ok := d.was[id]; ok {
		return strings.TrimPrefix(name, gone)
	}
	return id
}

// detector follows whether the kernel looks for a class: a machine can have it
// off, and then no hung task is not "none hung".
type detector struct {
	value int // seconds, of the ones that have a time; 0: off
	built bool
	off   time.Time // when it was last seen off
}

// readDetectors reads them all. The caller holds mu, or is alone.
func (r *Recorder) readDetectors(now time.Time) {
	for _, c := range hostClasses {
		if c.detector == "" {
			continue
		}
		d := r.detectors[c.class]
		if d.value, d.built = r.opts.setting(c.class); d.value == 0 {
			d.off = now
		}
		r.detectors[c.class] = d
	}
}

func kernelSetting(c pb.NodeHostEventClass) (value int, built bool) {
	read := func(path string) (int, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n, true
	}
	const sysctl = "/proc/sys/kernel/"
	watchdog := func(which string) (int, bool) {
		on, built := read(sysctl + which)
		thresh, _ := read(sysctl + "watchdog_thresh")
		if on == 0 {
			thresh = 0
		}
		return thresh, built
	}
	switch c {
	case hungTask:
		return read(sysctl + "hung_task_timeout_secs")
	case softLockup:
		return watchdog("soft_watchdog")
	case hardLockup:
		return watchdog("nmi_watchdog")
	case rcuStall:
		const rcu = "/sys/module/rcupdate/parameters/rcu_cpu_stall_"
		if off, _ := read(rcu + "suppress"); off != 0 {
			return 0, true
		}
		return read(rcu + "timeout")
	}
	return 0, false
}

// hostStatus is status for one class of the machine's own events.
func (v *window) hostStatus(c hostClass) (pb.NodeCountAbsence, string) {
	log := logTells(c.class)
	if !c.hooked() && !log && !c.seen {
		return notImplemented, "this ptop does not record it"
	}
	if _, on := v.since[failures]; !on {
		return disabled, "its class is not in --events"
	}
	det := v.detectors[c.class]
	if c.detector != "" && !det.built {
		return disabledInKernel, "the kernel was built without its " + c.detector
	}
	links := c.class == linkDown || c.class == linkUp
	switch {
	case links && v.linkWhy != "":
		return unsupported, v.linkWhy
	case !c.hooked() && !c.seen && v.logWhy != "":
		return unsupported, v.logWhy
	}
	if why, gone := v.missing[c.hook]; c.hooked() && gone {
		if log && v.logWhy == "" {
			return unsupported, c.needs + "; these are lines of the kernel's log, which leaves some out: " + why
		}
		return unsupported, c.needs + ": " + why
	}
	if c.detector != "" && !det.off.Before(v.from) {
		return disabledInKernel, "the " + c.detector + " is off, or was for part of the window (" + c.off + ")"
	}
	if since := v.hostSince[c.hook]; c.hooked() && v.from.Before(since) {
		return notCovered, "it has been watched since " + v.clock.wall(since).UTC().Format(time.RFC3339)
	}
	if why, detail := v.held(failures); why != whole {
		return why, detail
	}
	byLog := v.logWhy == "" && (!c.hooked() && !c.seen || c.class == fsError)
	for _, l := range v.losses {
		if l.touches(nodeEvent) && (l.host == 0 || l.host == c.class) && (!l.log || byLog) {
			return lossAbsence(l)
		}
	}
	if byLog && v.logBehind {
		return wasLost, "the kernel's log was written faster than ptop reads it"
	}
	switch c.class {
	case fsError:
		if v.logWhy != "" {
			return whole, "of ext4 alone: " + v.logWhy
		}
		return whole, "of ext4, and of XFS and btrfs as many as their lines in the kernel's log"
	case hungTask:
		return whole, fmt.Sprintf("a task blocked for more than %ds is reported, at every check that finds it so", det.value)
	case fsReadonly:
		return whole, fmt.Sprintf("ext4 and btrfs say it in the kernel's log; of others, and of a remount, the mount table is read every %v", v.every)
	case softLockup, hardLockup, rcuStall, storageTimeout:
		return whole, "lines of the kernel's log, in the words of " + logKernels
	case clockStep:
		if why, gone := v.missing[bpf.NodeHookClockAdjust]; gone {
			return whole, "who set it is not always known: " + why
		}
	case linkDown, linkUp:
		return whole, "of the interfaces between the machine and its pods (veth), none"
	case unclassified:
		return whole, "lines of the kernel's log at error level or worse that no pattern knows"
	}
	return whole, ""
}

// hostWhole says whether all of the machine's own events in the window were
// recorded, of the classes this kernel tells.
func (v *window) hostWhole() (pb.NodeCountAbsence, string) {
	for _, c := range hostClasses {
		switch why, detail := v.hostStatus(c); why {
		case whole, notImplemented, unsupported, disabledInKernel:
		default:
			return why, detail
		}
	}
	if why := cmp.Or(v.logWhy, v.linkWhy); why != "" {
		return unsupported, why
	}
	return whole, ""
}

type hostRow struct {
	tally
	row *pb.NodeHostEventRow
}

type hostTally struct {
	tally
	rows map[string]*hostRow
}

// countHost counts the window's events of the machine's own by class.
func (v *window) countHost(events []*pb.NodeEvent) (out []*pb.NodeHostEventCount) {
	by := map[pb.NodeHostEventClass]*hostTally{}
	for _, ev := range events {
		h := ev.GetHostEvent()
		if h == nil {
			continue
		}
		t := by[h.Class]
		if t == nil {
			t = &hostTally{rows: map[string]*hostRow{}}
			by[h.Class] = t
		}
		t.add(ev, v)
		row := &pb.NodeHostEventRow{Event: proto.Clone(h).(*pb.NodeHostEvent)}
		row.Event.Tid = 0
		if ev.Owner.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_NODE {
			row.Owner = ev.Owner
		}
		key, err := proto.MarshalOptions{Deterministic: true}.Marshal(row)
		if err != nil {
			continue
		}
		r := t.rows[string(key)]
		if r == nil {
			r = &hostRow{row: row}
			t.rows[string(key)] = r
		}
		r.add(ev, v)
	}
	for _, c := range hostClasses {
		n := &pb.NodeHostEventCount{Class: c.class}
		out = append(out, n)
		n.Absence, n.Detail = v.hostStatus(c)
		if !v.tells(c, n.Absence) {
			continue // nothing could have been recorded
		}
		t := by[c.class]
		if t == nil {
			t = &hostTally{}
		}
		if n.Absence == whole && t.lo != t.hi {
			n.Absence, n.Detail, n.AtMost = intervalCut, "", &t.hi
		}
		if n.Absence == whole {
			n.Count = &t.lo
		} else {
			n.AtLeast = &t.lo
		}
		n.First, n.Last = t.times()
		rows := make([]*hostRow, 0, len(t.rows))
		for _, r := range t.rows {
			rows = append(rows, r)
		}
		slices.SortFunc(rows, func(a, b *hostRow) int {
			return cmp.Or(cmp.Compare(b.hi, a.hi), a.first.Compare(b.first), cmp.Compare(a.row.String(), b.row.String()))
		})
		if len(rows) > maxRows {
			n.OmittedRows = uint64(len(rows) - maxRows)
			rows = rows[:maxRows]
		}
		for _, r := range rows {
			r.row.Count = r.lo
			if r.lo != r.hi {
				r.row.AtMost = &r.hi
			}
			r.row.First, r.row.Last = r.times()
			n.Rows = append(n.Rows, r.row)
		}
	}
	return out
}

// watchHost reads what the machine's own events depend on: what the kernel
// looks for, whether ext4 has been loaded, what the devices are called, and
// which filesystems are read-only. Once a second.
func (r *Recorder) watchHost(now time.Time) {
	if d := r.owners.devices; now.Sub(r.devicesAt) >= r.src.AggInterval() {
		if d != nil {
			d.refresh()
		}
		r.log.readonly(r.mounts.refresh(), d.named)
		r.owners.full.refresh()
		r.devicesAt = now
	}
	r.mu.Lock()
	r.readDetectors(now)
	r.mu.Unlock()
	for _, h := range r.src.AttachLate() {
		since := r.clock.now()
		r.mu.Lock()
		r.hostSince[h] = since
		r.mu.Unlock()
	}
}

// wireHost is the class of a loss of the machine's own events.
func (l loss) wireHost(k pb.NodeEventKind) pb.NodeHostEventClass {
	if k != nodeEvent {
		return 0
	}
	return l.host
}

// tells reports whether a class is recorded in a window of this status.
func (v *window) tells(c hostClass, why pb.NodeCountAbsence) bool {
	switch why {
	case disabled, notImplemented:
		return false
	case unsupported:
		return c.hooked() && logTells(c.class) && v.logWhy == ""
	}
	return true
}

// hostNow says why a class would not be seen as things are now. The caller
// holds mu.
func (r *Recorder) hostNow(class pb.NodeHostEventClass, missing map[bpf.NodeHook]string) (pb.NodeCountAbsence, string) {
	i := slices.IndexFunc(hostClasses, func(c hostClass) bool { return c.class == class })
	if i < 0 {
		return notImplemented, "this ptop does not record it"
	}
	now := r.clock.now()
	r.readDetectors(now)
	v := &window{
		from: now, to: now, asked: now, clock: r.clock, every: r.src.AggInterval(), missing: missing, detectors: r.detectors,
		since: map[pb.NodeEventClass]time.Time{failures: {}},
	}
	v.logWhy, _ = r.log.state()
	v.linkWhy = r.links.unwatched()
	why, detail := v.hostStatus(hostClasses[i])
	if why != disabledInKernel && v.tells(hostClasses[i], why) {
		return whole, ""
	}
	return why, detail
}

// setter is a process that was about to set the wall clock.
type setter struct {
	at    time.Time
	proc  *pb.NodeProcess
	owner *pb.NodeOwner
}

const (
	// stepSettle is how long after a step the kernel's record of who made it
	// has been read.
	stepSettle = 500 * time.Millisecond
	maxSetters = 64
)

func (r *Recorder) setting(rec bpf.NodeRecord) {
	r.clock.setting(r.clock.base.Add(rec.Boot))
	s := setter{at: r.clock.base.Add(rec.Boot), proc: process(rec), owner: r.owners.of(rec.CgroupID)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.setters = append(r.setters, s); len(r.setters) > maxSetters {
		r.setters = r.setters[1:]
	}
}

// fileSteps files the steps of the wall clock up to a time, with who made each.
// Two processes that set it between two looks at it leave that unknown.
func (r *Recorder) fileSteps(to time.Time) {
	for _, s := range r.clock.takeSteps(to) {
		var by *setter
		r.mu.Lock()
		one := true
		for i, k := range r.setters {
			if k.at.Before(s.since) || k.at.After(s.at) {
				continue
			}
			one = one && (by == nil || by.proc.GetPid() == k.proc.GetPid())
			by = &r.setters[i]
		}
		h := &pb.NodeHostEvent{Class: clockStep, StepNs: int64(s.by)}
		ev := &pb.NodeEvent{Owner: machine, Detail: &pb.NodeEvent_HostEvent{HostEvent: h}}
		if by != nil && one {
			ev.Process, ev.Owner, h.Command = by.proc, by.owner, by.proc.GetComm()
		}
		r.mu.Unlock()
		r.happened(ev, s.at)
	}
}

// happened files an event of the machine's own that ptop saw.
func (r *Recorder) happened(ev *pb.NodeEvent, at time.Time) {
	ev = &pb.NodeEvent{Time: timestamppb.New(at), Kind: nodeEvent, Owner: ev.Owner, Process: ev.Process, Detail: ev.Detail}
	msg, err := proto.Marshal(ev)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.file(ev, at, msg)
	r.match(ev, at, 0)
}
