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
// with no record is a class no ptop makes yet.
type hostClass struct {
	class pb.NodeHostEventClass
	hook  bpf.NodeHook
	rec   bpf.NodeKind
	needs string // of a kernel, for the hook to attach
}

var hostClasses = []hostClass{
	{blockError, bpf.NodeHookBlockError, bpf.NodeBlockError, "it needs Linux 5.18"},
	{fsError, bpf.NodeHookFSError, bpf.NodeFSError, "ext4 alone tells its errors, and it is not loaded"},
	{hungTask, bpf.NodeHookHungTask, bpf.NodeHungTask, "it needs a kernel built with the hung-task detector"},
	{machineCheck, bpf.NodeHookMachineCheck, bpf.NodeMachineCheck, "x86 alone has them"},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_READONLY},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_SOFT_LOCKUP},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_HARD_LOCKUP},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_RCU_STALL},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_STORAGE_TIMEOUT},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_CLOCK_STEP},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_DOWN},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_UP},
	{class: pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_UNCLASSIFIED},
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

func (d *devices) name(n bpf.NodeDevice) string {
	id := n.String()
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

// detector follows whether the kernel looks for hung tasks: a machine can have
// it off, and then no hung task is not "none hung". The caller holds
// Recorder.mu.
type detector struct {
	timeout func() (seconds int, built bool)
	seconds int
	built   bool
	off     time.Time // when it was last seen off
}

func (d *detector) read(now time.Time) {
	if d.seconds, d.built = d.timeout(); d.seconds == 0 {
		d.off = now
	}
}

// hungTaskTimeout is kernel.hung_task_timeout_secs. A kernel built without the
// detector has none.
func hungTaskTimeout() (seconds int, built bool) {
	b, err := os.ReadFile("/proc/sys/kernel/hung_task_timeout_secs")
	if err != nil {
		return 0, false
	}
	seconds, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	return seconds, true
}

// hostStatus is status for one class of the machine's own events.
func (v *window) hostStatus(c hostClass) (pb.NodeCountAbsence, string) {
	if c.rec == 0 {
		return notImplemented, "this ptop does not record it"
	}
	if _, on := v.since[failures]; !on {
		return disabled, "its class is not in --events"
	}
	if c.class == hungTask && !v.hung.built {
		return disabledInKernel, "the kernel was built without its hung-task detector"
	}
	if why, gone := v.missing[c.hook]; gone {
		return unsupported, c.needs + ": " + why
	}
	if c.class == hungTask && !v.hung.off.Before(v.from) {
		return disabledInKernel, "the hung-task detector is off, or was for part of the window (kernel.hung_task_timeout_secs is 0)"
	}
	if since := v.hostSince[c.hook]; v.from.Before(since) {
		return notCovered, "it has been watched since " + v.clock.wall(since).UTC().Format(time.RFC3339)
	}
	if why, detail := v.held(failures); why != whole {
		return why, detail
	}
	for _, l := range v.losses {
		if l.touches(nodeEvent) && (l.host == 0 || l.host == c.class) {
			return lossAbsence(l)
		}
	}
	switch c.class {
	case fsError:
		return whole, "of ext4 alone"
	case hungTask:
		return whole, fmt.Sprintf("a task blocked for more than %ds is reported, at every check that finds it so", v.hung.seconds)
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
		switch n.Absence {
		case disabled, notImplemented, unsupported:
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

// watchHost reads what the machine's own events depend on: whether hung tasks
// are looked for, whether ext4 has been loaded, and what the devices are
// called. Once a second.
func (r *Recorder) watchHost(now time.Time) {
	if d := r.owners.devices; d != nil && now.Sub(r.devicesAt) >= r.src.AggInterval() {
		d.refresh()
		r.devicesAt = now
	}
	r.mu.Lock()
	r.hung.read(now)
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
