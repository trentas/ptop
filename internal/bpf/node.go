//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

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

// NodeTracer is node mode's security core (#214): the execs, TCP connections
// and credential changes of every process on the machine, with no target.
type NodeTracer struct {
	coll  *ebpf.Collection
	mu    sync.Mutex // links: the budget detaches and attaches while Next reads
	links map[NodeHook]link.Link
	rb    *ringbuf.Reader
	rec   ringbuf.Record
	// Gaps is what did not attach, or may be missed: the probe is partial.
	Gaps []string
}

type nodeHook struct {
	hook                        NodeHook
	prog, group, event, without string
}

// nodeHooks are the programs, and what is missing without each.
var nodeHooks = []nodeHook{
	{NodeHookExec, "handle_node_exec", "sched", "sched_process_exec", "no exec is seen"},
	{NodeHookTCP, "handle_node_tcp", "sock", "inet_sock_set_state", "no connection is seen"},
	{NodeHookCred, "handle_node_cred", "", "", "no credential change is seen"},
	{NodeHookMkdir, "handle_node_mkdir", "", "", "a container that ends before its first event is read stays unresolved"},
}

func OpenNodeTracer() (*NodeTracer, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	var optional []string
	for _, h := range nodeHooks {
		optional = append(optional, h.prog)
	}
	spec, refused, err := loadCollectionSpec(nodeBPFObj, "node", optional...)
	if err != nil {
		return nil, err
	}
	var points []attachPoint
	for _, h := range nodeHooks {
		if ap, ok := attachPointFor(h.prog); ok {
			points = append(points, ap)
		}
	}
	view, err := loadKernelView(points)
	if err != nil {
		return nil, fmt.Errorf("node mode reads tasks, files and sockets through the kernel's BTF: %w", err)
	}
	t := &NodeTracer{links: map[NodeHook]link.Link{}}
	gap := func(what, why, without string) {
		t.Gaps = append(t.Gaps, fmt.Sprintf("%s not attached (%s): %s", what, why, without))
	}
	for _, h := range nodeHooks {
		if why, ok := refused[h.prog]; ok {
			delete(spec.Programs, h.prog)
			gap(h.group+"/"+h.event, why, h.without)
		}
	}
	for i, ap := range points {
		if v := view.check(ap); v.Refused != "" {
			delete(spec.Programs, ap.Program)
			points[i].Program = ""
			gap(v.Point(), v.Refused, withoutNodeHook(ap.Program))
		}
	}
	ring := spec.Maps["node_events"]
	if n := nodeRingBytes.Load(); n != 0 {
		ring.MaxEntries = n
	}
	if err := spec.Variables["wake_bytes"].Set(uint64(ring.MaxEntries / 4)); err != nil {
		return nil, fmt.Errorf("node: set wake_bytes: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, kprobeLoadError("load node collection", err)
	}
	t.coll = coll

	attached := 0
	for _, h := range nodeHooks {
		if coll.Programs[h.prog] == nil {
			continue
		}
		if err := t.Attach(h.hook); err != nil {
			gap(h.point(), err.Error(), h.without)
			continue
		}
		if h.hook != NodeHookMkdir {
			attached++
		}
		// A kprobe that attached says what it may still miss.
		for _, ap := range points {
			if ap.Program == h.prog && ap.Kind == AttachKindKprobe {
				for _, g := range view.check(ap).Gaps {
					t.Gaps = append(t.Gaps, "credential changes, at a kprobe on "+ap.Name+": "+g)
				}
			}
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

// Attach puts a hook back that Detach took off. One that is on stays.
func (t *NodeTracer) Attach(hook NodeHook) error {
	h := nodeHooks[hook]
	prog := t.coll.Programs[h.prog]
	if prog == nil {
		return errors.New(h.prog + " was not loaded")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.links == nil {
		return errors.New("node tracer closed")
	}
	if t.links[hook] != nil {
		return nil
	}
	var l link.Link
	var err error
	switch ap, isPoint := attachPointFor(h.prog); {
	case !isPoint:
		l, err = link.Tracepoint(h.group, h.event, prog, nil)
	case ap.Kind == AttachKindKprobe:
		l, err = link.Kprobe(ap.Name, prog, nil)
	default:
		l, err = link.AttachTracing(link.TracingOptions{Program: prog})
	}
	if err == nil {
		t.links[hook] = l
	}
	return err
}

// Detach takes a hook off. Its program stays loaded.
func (t *NodeTracer) Detach(hook NodeHook) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l := t.links[hook]; l != nil {
		_ = l.Close()
		delete(t.links, hook)
	}
}

// Attached reports whether a hook is on.
func (t *NodeTracer) Attached(hook NodeHook) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.links[hook] != nil
}

// Cost is what the programs have cost since the attach.
func (t *NodeTracer) Cost() (NodeCost, error) {
	progs := make([][]nodeProgCost, nodeKinds)
	for k := range uint32(nodeKinds) {
		progs[k] = make([]nodeProgCost, ebpf.MustPossibleCPU())
		if err := t.coll.Maps["node_cost"].Lookup(k, &progs[k]); err != nil {
			return NodeCost{}, err
		}
	}
	return sumNodeCost(progs), nil
}

// MapBytes is the kernel memory the maps are charged.
func (t *NodeTracer) MapBytes() uint64 {
	var n uint64
	for _, m := range t.coll.Maps {
		if info, err := m.Info(); err == nil {
			if b, ok := info.Memlock(); ok {
				n += b
			}
		}
	}
	return n
}

func withoutNodeHook(prog string) string {
	for _, h := range nodeHooks {
		if h.prog == prog {
			return h.without
		}
	}
	return ""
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

// Flush makes Next return ErrNodeFlushed after the records already there.
func (t *NodeTracer) Flush() error { return t.rb.Flush() }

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
	if t.coll != nil {
		t.coll.Close()
	}
	return nil
}
