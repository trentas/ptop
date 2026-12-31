//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// ErrNodeFlushed is what Next returns once it has delivered everything the
// ring held when Flush was called.
var ErrNodeFlushed = errors.New("node ring flushed")

// nodeRingBytes, when not 0, is the size of the kernel's ring.
var nodeRingBytes atomic.Uint32

// ShrinkNodeRingForSelftest makes the next tracers' ring one page, so that a
// planted burst overflows it. The returned func undoes it.
func ShrinkNodeRingForSelftest() func() {
	nodeRingBytes.Store(uint32(os.Getpagesize()))
	return func() { nodeRingBytes.Store(0) }
}

// NodeOptions is what a NodeTracer watches.
type NodeOptions struct {
	Core     bool // execs, connections, credential changes
	Failures bool // exits, signals, OOM kills, failed connections (#234)
	Syscalls bool // syscalls that failed (#242)
	Disk     bool // what is written to the disks (#240)
	Flows    bool // who talks to whom, and how much (#222)
	// AggInterval is how long failures are counted together. 0: 10s.
	AggInterval time.Duration
}

// NodeTracer is node mode's probe: what every process on the machine did
// (#214) and what failed (#234), with no target.
type NodeTracer struct {
	coll  *ebpf.Collection
	spec  *ebpf.CollectionSpec // coll's
	opts  NodeOptions
	mu    sync.Mutex // links and on: the budget detaches and attaches while Next reads
	links map[NodeHook]link.Link
	on    map[NodeHook]bool
	rb    *ringbuf.Reader
	rec   ringbuf.Record
	// Gaps is what did not attach, or may be missed: the probe is partial.
	Gaps    []string
	missing map[NodeHook]string // the hooks that did not attach, and why
	refused map[NodeHook]string // the hooks this kernel does not take, wanted or not
	dns     *nodeDNS            // nil when this kernel does not take it
	sys     *nodeSyscalls       // nil until it is wanted
	disk    *nodeDisk           // nil when it is not wanted, or this kernel does not take it
	drops   *nodeDrops          // nil when this kernel does not take it
	flows   *nodeFlows          // nil when it is not wanted, or this kernel does not take it
}

type nodeHook struct {
	hook                        NodeHook
	prog, group, event, without string
	// host is a hook of the machine's own events (#239). A kernel can be
	// without its event, which is then no gap in the probe: the class says it.
	host bool
}

// nodeHooks are the programs, and what is missing without each.
var nodeHooks = []nodeHook{
	{NodeHookExec, "handle_node_exec", "sched", "sched_process_exec", "no exec is seen", false},
	{NodeHookTCP, "handle_node_tcp", "sock", "inet_sock_set_state", "no connection is seen", false},
	{NodeHookCred, "handle_node_cred", "", "", "no credential change is seen", false},
	{NodeHookMkdir, "handle_node_mkdir", "", "", "a container that ends before its first event is read stays unresolved", false},
	{NodeHookExit, "handle_node_exit", "sched", "sched_process_exit", "no exit is seen", false},
	{NodeHookSignal, "handle_node_signal", "", "", "no signal is seen, and an OOM kill's victim can stay unresolved", false},
	{NodeHookOOM, "handle_node_oom", "oom", "mark_victim", "no OOM kill is seen", false},
	{NodeHookBlockError, "handle_node_block_error", "block", "block_rq_error", "no disk's error is seen", true},
	{NodeHookFSError, "handle_node_fs_error", "ext4", "ext4_error", "no filesystem's error is seen", true},
	{NodeHookHungTask, "handle_node_hung_task", "", "", "no hung task is seen", true},
	{NodeHookMachineCheck, "handle_node_machine_check", "mce", "mce_record", "no machine check is seen", true},
	{NodeHookClockSet, "handle_node_clock_set", "", "", "who sets the clock is not always known", false},
	{NodeHookClockAdjust, "handle_node_clock_adjust", "", "", "who sets the clock is not always known", false},
	{NodeHookConfig, "handle_node_config", "", "", "no replacement of a ConfigMap or a Secret is seen", false},
	{NodeHookOverflow, "handle_node_syn", "", "", "no accept queue is seen to overflow", false},
	{NodeHookNoListener, "handle_node_refused", "", "", "no connect to a port nobody listens on is seen", false},
	{NodeHookConntrackFull, "handle_node_conntrack_full", "", "", "no full conntrack table is seen", false},
	{NodeHookForkRefused, "handle_node_fork_refused", "", "", "no fork refused at pids.max is seen", false},
	{NodeHookFDRefused, "handle_node_fd_refused", "", "", "no descriptor refused is seen", false},
	{NodeHookWriteRefused, "handle_node_write", "", "", "no write refused by a full disk is seen", false},
	{NodeHookSynack, "handle_node_synack", "tcp", "tcp_retransmit_synack", "no handshake is seen to stop halfway", false},
}

// progs are h's programs: one, but for three hooks, which have all or none.
func (h nodeHook) progs() []string {
	switch h.hook {
	case NodeHookOverflow:
		return []string{h.prog, "handle_node_ack", "handle_node_ack6"}
	case NodeHookNoListener:
		return []string{h.prog, "handle_node_refused6"}
	case NodeHookWriteRefused:
		return []string{h.prog, "handle_node_writev", "handle_node_splice", "handle_node_fsync", "handle_node_fallocate", "handle_node_open"}
	}
	return []string{h.prog}
}

// wanted reports whether opts asks for a hook. NodeHookTCP's program is
// NodeHookTCPFailures' too.
func (o NodeOptions) wanted(h NodeHook) bool {
	switch h {
	case NodeHookMkdir:
		return true
	case NodeHookExec, NodeHookTCP, NodeHookCred:
		return o.Core
	case NodeHookSyscalls:
		return o.Syscalls
	case NodeHookDisk:
		return o.Disk
	case NodeHookFlows:
		return o.Flows
	}
	return o.Failures
}

func OpenNodeTracer(opts NodeOptions) (*NodeTracer, error) {
	if opts.AggInterval <= 0 {
		opts.AggInterval = NodeAggInterval
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	var optional []string
	for _, h := range nodeHooks {
		optional = append(optional, h.progs()...)
	}
	spec, refused, err := loadCollectionSpec(nodeBPFObj, "node", optional...)
	if err != nil {
		return nil, err
	}
	var points []attachPoint
	for _, h := range nodeHooks {
		for _, name := range h.progs() {
			if ap, ok := attachPointFor(name); ok {
				points = append(points, ap)
			}
		}
	}
	symbols := slices.Clone(points)
	for _, name := range nodeDNSPrograms {
		ap, _ := attachPointFor(name)
		symbols = append(symbols, ap)
	}
	view, err := loadKernelView(symbols)
	if err != nil {
		return nil, fmt.Errorf("node mode reads tasks, files and sockets through the kernel's BTF: %w", err)
	}
	t := &NodeTracer{opts: opts, links: map[NodeHook]link.Link{}, on: map[NodeHook]bool{}, missing: map[NodeHook]string{}, refused: map[NodeHook]string{}}
	// absent: the kernel has no such event.
	gap := func(h nodeHook, what, why string, absent bool) {
		for _, k := range h.hooks() {
			t.refused[k] = fmt.Sprintf("%s not attached (%s)", what, why)
		}
		wanted := slices.DeleteFunc(h.hooks(), func(k NodeHook) bool { return !opts.wanted(k) })
		if len(wanted) == 0 {
			return
		}
		for _, k := range wanted {
			t.missing[k] = fmt.Sprintf("%s not attached (%s)", what, why)
		}
		if h.host && absent {
			return
		}
		t.Gaps = append(t.Gaps, fmt.Sprintf("%s not attached (%s): %s", what, why, h.without))
	}
	for _, h := range nodeHooks {
		if why, ok := refused[h.prog]; ok {
			delete(spec.Programs, h.prog)
			gap(h, h.group+"/"+h.event, why, false)
		}
		if prog := spec.Programs[h.prog]; prog != nil && h.host {
			// Its record is another kernel's, or another architecture's.
			if why := checkNodeRecord(prog, view); why != "" {
				delete(spec.Programs, h.prog)
				_, err := readTracepointFormat(h.group, h.event)
				gap(h, h.group+"/"+h.event, why, errors.Is(err, os.ErrNotExist))
			}
		}
	}
	later := map[string]string{} // by program: the module it waits for is not there
	for i, ap := range points {
		if v := view.check(ap); v.Refused != "" {
			if ap.Module != "" && v.Refused == ap.Module+notLoaded {
				later[ap.Program] = v.Refused
				t.refused[nodeHookOf(ap.Program).hook] = v.Refused
				continue
			}
			delete(spec.Programs, ap.Program)
			points[i].Program = ""
			gap(nodeHookOf(ap.Program), v.Point(), v.Refused, v.Refused == noSuchEvent)
		}
	}
	for _, h := range nodeHooks {
		if slices.ContainsFunc(h.progs(), func(name string) bool { return spec.Programs[name] == nil }) {
			for _, name := range h.progs() {
				delete(spec.Programs, name)
			}
		}
	}
	ring := spec.Maps["node_events"]
	if n := nodeRingBytes.Load(); n != 0 {
		ring.MaxEntries = n
	}
	if err := spec.Variables["wake_bytes"].Set(uint64(ring.MaxEntries / 4)); err != nil {
		return nil, fmt.Errorf("node: set wake_bytes: %w", err)
	}
	if deriveGroupDead.Load() {
		if err := spec.Variables["derive_group_dead"].Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("node: set derive_group_dead: %w", err)
		}
	}
	if err := spec.Variables["agg_interval_ns"].Set(uint64(opts.AggInterval)); err != nil {
		return nil, fmt.Errorf("node: set agg_interval_ns: %w", err)
	}
	if err := spec.Variables["tcp_wants"].Set(uint32(0)); err != nil {
		return nil, fmt.Errorf("node: set tcp_wants: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, kprobeLoadError("load node collection", err)
	}
	t.coll, t.spec = coll, spec

	attached := 0
	for _, h := range nodeHooks {
		if coll.Programs[h.prog] == nil {
			continue
		}
		hooks := slices.DeleteFunc(h.hooks(), func(h NodeHook) bool { return !opts.wanted(h) })
		if len(hooks) == 0 {
			continue
		}
		if why, ok := later[h.prog]; ok { // and until then there is none to miss
			t.missing[h.hook] = why
			continue
		}
		var err error
		for _, hook := range hooks {
			err = errors.Join(err, t.Attach(hook))
		}
		if err != nil {
			gap(h, h.point(), err.Error(), errors.Is(err, os.ErrNotExist))
			continue
		}
		if h.hook != NodeHookMkdir {
			attached++
		}
		if h.hook == NodeHookWriteRefused {
			if seen, err := t.seesFallocate(); err != nil || !seen {
				t.Gaps = append(t.Gaps, "vfs_fallocate is not reached on this kernel, which has it inlined: no fallocate() refused by a full disk is seen")
			}
		}
		// A kprobe that attached says what it may still miss.
		what := "credential changes"
		switch h.hook {
		case NodeHookClockSet, NodeHookClockAdjust:
			what = "who set the clock"
		case NodeHookConfig:
			what = "replaced volumes"
		case NodeHookOverflow:
			what = "full accept queues"
		case NodeHookNoListener:
			what = "connects to a port nobody listens on"
		case NodeHookConntrackFull:
			what = "full conntrack tables"
		case NodeHookForkRefused:
			what = "forks refused at pids.max"
		case NodeHookFDRefused:
			what = "refused descriptors"
		case NodeHookWriteRefused:
			what = "writes refused by a full disk"
		}
		for _, ap := range points {
			if slices.Contains(h.progs(), ap.Program) && ap.Kind.atFunction() {
				for _, g := range view.check(ap).Gaps {
					t.Gaps = append(t.Gaps, what+", at a "+string(ap.Kind)+" on "+ap.Name+": "+g)
				}
			}
		}
	}
	if t.openDNS(view) {
		attached++
	}
	if t.openDrops(view) {
		attached++
	}
	if opts.Syscalls {
		if t.WatchSyscalls(true); t.missing[NodeHookSyscalls] == "" {
			attached++
		} else {
			t.Gaps = append(t.Gaps, t.missing[NodeHookSyscalls]+": no failed syscall is seen")
		}
	}
	if opts.Disk {
		if t.disk, err = openNodeDisk(view, opts.AggInterval); err == nil {
			err = t.Attach(NodeHookDisk)
		}
		if err == nil {
			attached++
		} else {
			t.missing[NodeHookDisk] = fmt.Sprintf("writeback/writeback_dirty_folio not attached (%v)", err)
			t.Gaps = append(t.Gaps, t.missing[NodeHookDisk]+": "+nodeDiskWithout)
		}
	}
	if opts.Flows {
		if t.flows, err = openNodeFlows(view, opts.AggInterval); err == nil {
			err = t.Attach(NodeHookFlows)
		}
		if err == nil {
			attached++
			if why := t.FlowTranslations(); why != "" {
				t.Gaps = append(t.Gaps, why)
			}
		} else {
			t.missing[NodeHookFlows] = fmt.Sprintf("sock/inet_sock_set_state not attached (%v)", err)
			t.Gaps = append(t.Gaps, t.missing[NodeHookFlows]+": "+nodeFlowsWithout)
		}
	}
	if attached == 0 {
		gaps := t.Gaps
		t.Close()
		return nil, fmt.Errorf("node mode attached nothing: %v", gaps)
	}
	if t.rb, err = ringbuf.NewReader(coll.Maps["node_events"]); err != nil {
		t.Close()
		return nil, fmt.Errorf("node ringbuf reader: %w", err)
	}
	t.rb.SetDeadline(time.Now().Add(nodePoll))
	return t, nil
}

// seesFallocate makes a call that fails, and looks whether the program saw it.
func (t *NodeTracer) seesFallocate() (bool, error) {
	fd, err := unix.MemfdCreate("ptop", unix.MFD_CLOEXEC)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	_ = unix.Fallocate(fd, 0, 0, 0) // EINVAL: a length of 0
	var seen uint32
	err = t.coll.Variables["fallocate_seen"].Get(&seen)
	return seen == 1, err
}

// checkNodeRecord says why the kernel's BTF does not have the record a program
// reads through it. The load of the whole object would fail on it.
func checkNodeRecord(prog *ebpf.ProgramSpec, view kernelView) string {
	c, ok := checkTracepointProgram(prog, readTracepointFormat)
	if !ok || !c.Relocated {
		return ""
	}
	return checkRelocated(c.ctx, view.btf)
}

// AttachLate attaches the hooks whose code was not in the kernel yet: ext4's, loaded
// by its first mount where it is a module, and nf_conntrack's, by the first rule that
// needs it. It returns the ones it attached.
func (t *NodeTracer) AttachLate() (out []NodeHook) {
	for _, hook := range []NodeHook{NodeHookFSError, NodeHookConntrackFull} {
		if t.attachLate(hook) {
			out = append(out, hook)
		}
	}
	return out
}

func (t *NodeTracer) attachLate(hook NodeHook) bool {
	prog := hookEntry(hook).prog
	ap, _ := attachPointFor(prog)
	t.mu.Lock()
	late := t.missing[hook] != "" && t.opts.wanted(hook) && t.coll.Programs[prog] != nil &&
		(ap.Module == "" || t.missing[hook] == ap.Module+notLoaded)
	t.mu.Unlock()
	if !late {
		return false
	}
	if ap.Module != "" {
		if _, err := os.Stat("/sys/module/" + ap.Module); err != nil {
			return false
		}
		// Its types can be read now, once.
		why := ""
		if view, err := loadKernelView([]attachPoint{ap}); err != nil {
			why = err.Error()
		} else {
			why = view.check(ap).Refused
		}
		if why == "" {
			if err := t.Attach(hook); err != nil {
				why = err.Error()
			}
		}
		if why != "" {
			t.mu.Lock()
			t.missing = maps.Clone(t.missing)
			t.missing[hook] = fmt.Sprintf("kprobe %s not attached (%s)", ap.Name, why)
			t.refused[hook] = t.missing[hook]
			t.mu.Unlock()
			return false
		}
	} else if t.Attach(hook) != nil {
		return false
	}
	t.mu.Lock()
	t.missing = maps.Clone(t.missing)
	delete(t.missing, hook)
	delete(t.refused, hook)
	wanted := t.opts.wanted(hook)
	t.mu.Unlock()
	if !wanted { // the class went off meanwhile
		t.Detach(hook)
		return false
	}
	return true
}

// openDNS loads the DNS lane and, when the failures are wanted, attaches it.
func (t *NodeTracer) openDNS(view kernelView) (attached bool) {
	d, gaps, err := openNodeDNS(view)
	if err == nil {
		t.dns = d
		if !t.opts.wanted(NodeHookDNS) {
			return false
		}
		if err = t.Attach(NodeHookDNS); err == nil {
			t.Gaps = append(t.Gaps, gaps...)
			return true
		}
	}
	why := fmt.Sprintf("DNS not attached (%v)", err)
	t.refused[NodeHookDNS] = why
	if t.opts.wanted(NodeHookDNS) {
		t.missing[NodeHookDNS] = why
		t.Gaps = append(t.Gaps, why+": "+nodeDNSWithout)
	}
	return false
}

// attachDNS is Attach for the DNS lane. The caller holds mu.
func (t *NodeTracer) attachDNS() error {
	if t.dns == nil {
		return errors.New(t.refused[NodeHookDNS])
	}
	l, err := t.dns.attach()
	if err == nil {
		t.links[NodeHookDNS], t.on[NodeHookDNS] = l, true
	}
	return err
}

// point names where h attaches.
func (h nodeHook) point() string {
	switch ap, ok := attachPointFor(h.prog); {
	case !ok:
		return h.group + "/" + h.event
	case ap.Kind == AttachKindKprobe:
		return "kprobe " + ap.Name
	default:
		return "tp_btf " + ap.Name
	}
}

// tcpHooks share one program, and tcp_wants says which of them are on.
var tcpHooks = map[NodeHook]uint32{NodeHookTCP: 1, NodeHookTCPFailures: 2}

// setTCP turns one of the TCP hooks on or off, and reports how many are on.
func (t *NodeTracer) setTCP(hook NodeHook, on bool) (int, error) {
	var bits uint32
	n := 0
	for h, bit := range tcpHooks {
		if h == hook && on || h != hook && t.on[h] {
			bits |= bit
			n++
		}
	}
	return n, t.coll.Variables["tcp_wants"].Set(bits)
}

func hookEntry(hook NodeHook) nodeHook {
	if hook == NodeHookTCPFailures {
		hook = NodeHookTCP
	}
	for _, h := range nodeHooks {
		if h.hook == hook {
			return h
		}
	}
	panic(fmt.Sprintf("node: no program for hook %d", hook))
}

// openDrops loads the count of dropped packets and, when the failures are wanted,
// attaches it.
func (t *NodeTracer) openDrops(view kernelView) (attached bool) {
	wanted := t.opts.wanted(NodeHookDrops)
	d, err := openNodeDrops(view, t.opts.AggInterval)
	if err == nil {
		if t.drops = d; !wanted {
			return false
		}
		if err = t.Attach(NodeHookDrops); err == nil {
			return true
		}
	}
	why := fmt.Sprintf("skb/kfree_skb not attached (%v)", err)
	t.refused[NodeHookDrops] = why
	if wanted {
		t.missing[NodeHookDrops] = why
		t.Gaps = append(t.Gaps, why+": "+nodeDropsWithout)
	}
	return false
}

// Attach puts a hook back that Detach took off. One that is on stays.
func (t *NodeTracer) Attach(hook NodeHook) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var h nodeHook
	var prog *ebpf.Program
	if hook != NodeHookDNS && hook != NodeHookSyscalls && hook != NodeHookDisk && hook != NodeHookDrops && hook != NodeHookFlows {
		h = hookEntry(hook)
		if prog = t.coll.Programs[h.prog]; prog == nil {
			return errors.New(h.prog + " was not loaded")
		}
	}
	if t.links == nil {
		return errors.New("node tracer closed")
	}
	if t.on[hook] {
		return nil
	}
	if hook == NodeHookDNS {
		return t.attachDNS()
	}
	if hook == NodeHookSyscalls {
		if t.sys == nil {
			return errors.New("the failed syscalls' program was not loaded")
		}
		l, err := t.sys.attach()
		if err == nil {
			t.links[hook], t.on[hook] = l, true
		}
		return err
	}
	if hook == NodeHookDisk {
		if t.disk == nil {
			return errors.New("the disk writes' program was not loaded")
		}
		l, err := t.disk.attach()
		if err == nil {
			t.links[hook], t.on[hook] = l, true
		}
		return err
	}
	if hook == NodeHookDrops {
		if t.drops == nil {
			return errors.New("the dropped packets' program was not loaded")
		}
		l, err := t.drops.attach()
		if err == nil {
			t.links[hook], t.on[hook] = l, true
		}
		return err
	}
	if hook == NodeHookFlows {
		if t.flows == nil {
			return errors.New("the flows' programs were not loaded")
		}
		l, err := t.flows.attach()
		if err == nil {
			t.links[hook], t.on[hook] = l, true
		}
		return err
	}
	if tcpHooks[hook] != 0 {
		if _, err := t.setTCP(hook, true); err != nil {
			return err
		}
		if t.links[h.hook] != nil {
			t.on[hook] = true
			return nil
		}
	}
	var l link.Link
	var err error
	switch ap, isPoint := attachPointFor(h.prog); {
	case !isPoint:
		l, err = link.Tracepoint(h.group, h.event, prog, nil)
	case ap.Kind == AttachKindKprobe:
		var all links
		for _, name := range h.progs() {
			ap, _ := attachPointFor(name)
			one, err1 := link.Kprobe(ap.Name, t.coll.Programs[name], nil)
			if err1 != nil {
				_ = all.Close()
				err = fmt.Errorf("kprobe %s: %w", ap.Name, err1)
				break
			}
			all.all = append(all.all, one)
		}
		l = &all
	default:
		var all links
		for _, name := range h.progs() {
			one, err1 := attachTracing(t.coll, t.spec, name)
			if err1 != nil {
				_ = all.Close()
				if err = err1; name != h.prog { // the first is what the gap is named by
					ap, _ := attachPointFor(name)
					err = fmt.Errorf("%s: %w", ap.Name, err1)
				}
				break
			}
			all.all = append(all.all, one)
		}
		l = &all
	}
	if err == nil {
		t.links[h.hook], t.on[hook] = l, true
	}
	return err
}

// Detach takes a hook off. Its program stays loaded.
func (t *NodeTracer) Detach(hook NodeHook) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.on[hook] {
		return
	}
	delete(t.on, hook)
	if tcpHooks[hook] != 0 {
		if left, _ := t.setTCP(hook, false); left > 0 {
			return
		}
		hook = NodeHookTCP
	}
	if l := t.links[hook]; l != nil {
		_ = l.Close()
		delete(t.links, hook)
	}
}

// Attached reports whether a hook is on.
func (t *NodeTracer) Attached(hook NodeHook) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.on[hook]
}

// WatchFailures turns the failure class on or off while the tracer runs
// (#235). Off, its hooks cost nothing. What does not attach is in Missing.
func (t *NodeTracer) WatchFailures(on bool) {
	t.mu.Lock()
	t.opts.Failures = on
	t.missing = maps.Clone(t.missing)
	t.mu.Unlock()
	watch := func(k NodeHook, point string) {
		if (NodeOptions{Core: true}).wanted(k) {
			return
		}
		if !on {
			t.Detach(k)
			return
		}
		t.mu.Lock()
		why := t.refused[k]
		t.mu.Unlock()
		if why == "" {
			if err := t.Attach(k); err != nil {
				why = fmt.Sprintf("%s not attached (%v)", point, err)
			}
		}
		t.mu.Lock()
		delete(t.missing, k)
		if why != "" {
			t.missing[k] = why
		}
		t.mu.Unlock()
	}
	for _, h := range nodeHooks {
		for _, k := range h.hooks() {
			watch(k, h.point())
		}
	}
	watch(NodeHookDNS, "DNS")
	watch(NodeHookDrops, "skb/kfree_skb")
}

// WatchSyscalls turns the count of failed syscalls on or off while the tracer
// runs (#242). It is loaded the first time, and stays. What does not attach is
// in Missing.
func (t *NodeTracer) WatchSyscalls(on bool) {
	const hook = NodeHookSyscalls
	t.mu.Lock()
	t.opts.Syscalls = on
	t.missing = maps.Clone(t.missing)
	delete(t.missing, hook)
	loaded := t.sys != nil
	t.mu.Unlock()
	if !on {
		t.Detach(hook)
		return
	}
	var err error
	if !loaded {
		var s *nodeSyscalls
		if s, err = openNodeSyscalls(t.opts.AggInterval); err == nil {
			t.mu.Lock()
			t.sys = s
			t.mu.Unlock()
		}
	}
	if err == nil {
		err = t.Attach(hook)
	}
	if err != nil {
		t.mu.Lock()
		t.missing[hook] = fmt.Sprintf("raw_syscalls/sys_exit not attached (%v)", err)
		t.mu.Unlock()
	}
}

// syscalls is the count of failed syscalls, nil until it is wanted.
func (t *NodeTracer) syscalls() *nodeSyscalls {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sys
}

// SyscallArgs reports whether a failed call's arguments are read, and so whether
// what it was made on is known: from Linux 5.15.
func (t *NodeTracer) SyscallArgs() bool {
	s := t.syscalls()
	return s != nil && s.args
}

// Aggregates reads the failures counted, by interval. done takes the intervals
// that ended before it (their rows are removed); the others are read and stay. The
// failed syscalls' open ones are read when calls asks for them.
func (t *NodeTracer) Aggregates(done time.Duration, calls bool) (ended, open []NodeAggregate, err error) {
	last := uint64(max(done, 0) / t.opts.AggInterval) // the first interval not ended by then
	for _, name := range []string{"node_agg", "node_ports"} {
		m := t.coll.Maps[name]
		var k nodeAggKey
		var v nodeAggVal
		var gone []nodeAggKey
		of := len(ended)
		it := m.Iterate()
		for it.Next(&k, &v) {
			a := k.aggregate(v, t.opts.AggInterval)
			if k.Slot < last {
				gone = append(gone, k)
				ended = append(ended, a)
			} else {
				open = append(open, a)
			}
		}
		err = errors.Join(err, it.Err())
		for i := range gone {
			// Read again as it goes: a run that began in the interval may have
			// counted since.
			if m.LookupAndDelete(&gone[i], &v) == nil {
				ended[of+i] = gone[i].aggregate(v, t.opts.AggInterval)
			}
		}
	}
	done1, open1, err1 := t.syscalls().aggregates(last, t.opts.AggInterval, calls)
	done2, open2, err2 := t.drops.aggregates(last, t.opts.AggInterval)
	return append(append(ended, done1...), done2...), append(append(open, open1...), open2...), errors.Join(err, err1, err2)
}

// SetMachineAddrs says which addresses are the machine's own, for where the client
// of a NodeNoListener is, and the inode of its network namespace. addrs is nil when
// they could not be read: a client that is not in the same namespace is then
// NodeClientUnknown.
func (t *NodeTracer) SetMachineAddrs(netns uint32, addrs []netip.Addr) error {
	m := t.coll.Maps["node_addrs"]
	want := map[[16]byte]bool{}
	for _, a := range addrs {
		if !a.IsLoopback() {
			want[a.As16()] = true
		}
	}
	err := t.coll.Variables["machine_netns"].Set(netns)
	var k [16]byte
	var v uint8
	var gone [][16]byte
	it := m.Iterate()
	for it.Next(&k, &v) {
		if !want[k] {
			gone = append(gone, k)
		}
		delete(want, k)
	}
	err = errors.Join(err, it.Err())
	for _, k := range gone {
		_ = m.Delete(&k)
	}
	for k := range want {
		err = errors.Join(err, m.Put(&k, uint8(1)))
	}
	known := uint32(1)
	if addrs == nil || err != nil {
		known = 0
	}
	return errors.Join(err, t.coll.Variables["addrs_known"].Set(known))
}

// AggInterval is how long failures are counted together.
func (t *NodeTracer) AggInterval() time.Duration { return t.opts.AggInterval }

// Skipped is how many runs of each hook's program the kernel skipped, because
// one was already running on that CPU: each may be an event not recorded
// (#236). The hooks that skipped none are left out.
func (t *NodeTracer) Skipped() map[NodeHook]uint64 {
	out := map[NodeHook]uint64{}
	t.mu.Lock()
	opts := t.opts
	for _, h := range nodeHooks {
		var skipped uint64
		for _, name := range h.progs() {
			if p := t.coll.Programs[name]; p != nil {
				if s, err := p.Stats(); err == nil {
					skipped += s.RecursionMisses
				}
			}
		}
		for _, k := range h.hooks() {
			if skipped > 0 && opts.wanted(k) {
				out[k] = skipped
			}
		}
	}
	if n := t.dns.skipped(); n > 0 && opts.wanted(NodeHookDNS) {
		out[NodeHookDNS] = n
	}
	t.mu.Unlock()
	if n := t.syscalls().skipped(); n > 0 && opts.wanted(NodeHookSyscalls) {
		out[NodeHookSyscalls] = n
	}
	if n := t.disk.skipped(); n > 0 {
		out[NodeHookDisk] = n
	}
	if n := t.drops.skipped(); n > 0 && opts.wanted(NodeHookDrops) {
		out[NodeHookDrops] = n
	}
	if n := t.flows.skipped(); n > 0 {
		out[NodeHookFlows] = n
	}
	return out
}

// Cost is what the programs have cost since the attach.
func (t *NodeTracer) Cost() (NodeCost, error) {
	var progs [][]nodeProgCost
	own := map[NodeHook]float64{}
	for _, coll := range t.collections() {
		for k := range uint32(nodeKinds) {
			cpus := make([]nodeProgCost, ebpf.MustPossibleCPU())
			if err := coll.Maps["node_cost"].Lookup(k, &cpus); err != nil {
				return NodeCost{}, err
			}
			progs = append(progs, cpus)
			if hook, alone := map[NodeKind]NodeHook{NodeWriteRefused: NodeHookWriteRefused, NodeFDRefused: NodeHookFDRefused}[NodeKind(k)]; alone {
				own[hook] += sumNodeCost([][]nodeProgCost{cpus}).Ns
			}
		}
	}
	cost := sumNodeCost(progs)
	cost.Own = own
	// Those that can run millions of times a second are timed whole.
	for _, one := range t.busy() {
		for prog, tripNs := range one.tripNs {
			cpus := make([]nodeProgCost, ebpf.MustPossibleCPU())
			if err := one.coll.Maps["node_cost"].Lookup(uint32(prog), &cpus); err != nil {
				return NodeCost{}, err
			}
			c := sumNodeCost([][]nodeProgCost{cpus})
			ns := c.Ns + float64(c.Runs)*tripNs
			cost.Runs += c.Runs
			cost.Ns += ns
			cost.Own[one.hook] += ns
		}
	}
	return cost, nil
}

// MapBytes is the kernel memory the maps are charged.
func (t *NodeTracer) MapBytes() uint64 {
	var n uint64
	colls := t.collections()
	for _, one := range t.busy() {
		colls = append(colls, one.coll)
	}
	for _, coll := range colls {
		for _, m := range coll.Maps {
			if info, err := m.Info(); err == nil {
				if b, ok := info.Memlock(); ok {
					n += b
				}
			}
		}
	}
	return n
}

// busyProg is a hook whose programs cost more than their timed mean, each by its tripNs
// a run.
type busyProg struct {
	hook   NodeHook
	coll   *ebpf.Collection
	tripNs []float64 // by its place in node_cost
}

func (t *NodeTracer) busy() (out []busyProg) {
	if s := t.syscalls(); s != nil {
		out = append(out, busyProg{NodeHookSyscalls, s.coll, []float64{nodeSyscallTripNs}})
	}
	if t.disk != nil {
		out = append(out, busyProg{NodeHookDisk, t.disk.coll, []float64{nodeDiskTripNs}})
	}
	if t.drops != nil {
		out = append(out, busyProg{NodeHookDrops, t.drops.coll, []float64{nodeDropTripNs}})
	}
	if t.flows != nil {
		out = append(out, busyProg{NodeHookFlows, t.flows.coll, []float64{nodeFlowTripNs, nodeFlowNATTripNs}})
	}
	return out
}

func (t *NodeTracer) collections() []*ebpf.Collection {
	if t.dns == nil {
		return []*ebpf.Collection{t.coll}
	}
	return []*ebpf.Collection{t.coll, t.dns.coll}
}

func nodeHookOf(prog string) nodeHook {
	for _, h := range nodeHooks {
		if slices.Contains(h.progs(), prog) {
			return h
		}
	}
	panic("node: no hook for program " + prog)
}

// hooks are the hooks one program is.
func (h nodeHook) hooks() []NodeHook {
	if h.hook == NodeHookTCP {
		return []NodeHook{NodeHookTCP, NodeHookTCPFailures}
	}
	return []NodeHook{h.hook}
}

// Missing is the hooks asked for that did not attach, and why.
func (t *NodeTracer) Missing() map[NodeHook]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.missing)
}

// Next blocks until the next record: io.EOF once closed, ErrNodeFlushed once
// what a Flush found in the ring has been delivered. Any other error is of one
// record, and the caller reads on.
func (t *NodeTracer) Next() (NodeRecord, error) {
	for {
		switch err := t.rb.ReadInto(&t.rec); {
		case errors.Is(err, os.ErrDeadlineExceeded):
			// The poll: the records the programs did not wake the reader for.
			t.rb.SetDeadline(time.Now().Add(nodePoll))
			continue
		case errors.Is(err, ringbuf.ErrClosed):
			return NodeRecord{}, io.EOF
		case errors.Is(err, ringbuf.ErrFlushed):
			return NodeRecord{}, ErrNodeFlushed
		case err != nil:
			return NodeRecord{}, err
		}
		return parseNodeRecord(t.rec.RawSample)
	}
}

// nodePoll is how often the reader reads the ring when no record woke it. A
// dump does not wait for it: Flush does.
const nodePoll = 100 * time.Millisecond

// Flush makes Next and NextDNS return ErrNodeFlushed after the records already
// there.
func (t *NodeTracer) Flush() error {
	err := t.rb.Flush()
	if t.dns != nil {
		err = errors.Join(err, t.dns.rb.Flush())
	}
	return err
}

// Lost is how many records the kernel's ring had no room for, by kind, since
// the attach. The kinds that lost none are left out.
func (t *NodeTracer) Lost() map[NodeKind]uint64 {
	out := map[NodeKind]uint64{}
	for k := range uint32(nodeKinds) {
		var n uint64
		if err := t.coll.Maps["node_lost"].Lookup(k, &n); err == nil && n > 0 {
			out[NodeKind(k)] = n
		}
	}
	if n := t.dns.counts().Lost; n > 0 {
		out[NodeDNSFailure] = n
	}
	if n := t.syscalls().lost(); n > 0 {
		out[NodeSyscallError] = n
	}
	if n := t.disk.lost(); n > 0 {
		out[NodeDiskWritten] = n
	}
	if n := t.flows.lost(); n > 0 {
		out[NodeFlowCounted] = n
	}
	maps.Copy(out, t.drops.lost())
	return out
}

func (t *NodeTracer) Close() error {
	if t == nil {
		return nil
	}
	if t.rb != nil {
		_ = t.rb.Close()
	}
	t.mu.Lock()
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	t.mu.Unlock()
	t.dns.close()
	t.syscalls().close()
	t.disk.close()
	t.drops.close()
	t.flows.close()
	if t.coll != nil {
		t.coll.Close()
	}
	return nil
}
