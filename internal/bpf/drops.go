//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// DropsTracer loads drops.bpf.o: the target's packets that the kernel threw away (#232).
type DropsTracer struct {
	coll    *ebpf.Collection
	links   []link.Link
	reasons *dropReasons
	gaps    []string
	keys    []dropsKey
	vals    []dropsVal
}

// dropsHooks are where the program learns what is the target's. A return goes before its
// entry, so a call is seen whole or not at all.
var dropsHooks = []struct{ program, missed string }{
	{"handle_drops_connect", "the packets of the connections the target opens"},
	{"handle_drops_accept", "the packets of the connections it accepts"},
	{"handle_drops_listening", "those of the ports it listens on, for up to 5s,"},
	{"handle_drops_listen", ""},
	{"handle_drops_bound", "those of its UDP ports, for up to 5s,"},
	{"handle_drops_bind", ""},
}

// OpenDropsTracer returns an error wrapping ErrNoDropReason on a kernel that gives none.
func OpenDropsTracer(target Target) (*DropsTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	view, err := loadKernelView(nil)
	if err != nil {
		return nil, err
	}
	ap, _ := attachPointFor("handle_drops")
	v := view.check(ap)
	if v.Refused != "" {
		return nil, fmt.Errorf("%w (%s: %s)", ErrNoDropReason, v.Point(), v.Refused)
	}
	spec, _, err := loadCollectionSpec(dropsBPFObj, "drops")
	if err != nil {
		return nil, err
	}
	// The names of a module's reasons are looked for as one is met, in types read then: the
	// kernel's, all of them, are not kept for it.
	t := &DropsTracer{reasons: readDropReasons(view.btf, func(name string) (*btf.Spec, error) { return btf.NewCache().Module(name) })}
	if err := setDropVariables(spec, t.reasons, v.Has["rx_sk"]); err != nil {
		return nil, err
	}
	if n := nodeDropRows.Load(); n != 0 {
		spec.Maps["drops_rows"].MaxEntries, spec.Maps["drops_rest"].MaxEntries = n, n
	}
	for _, h := range dropsHooks {
		ap, _ := attachPointFor(h.program)
		if v := view.check(ap); v.Refused != "" {
			delete(spec.Programs, h.program)
			t.gap(h.missed, v.Point(), v.Refused)
		}
	}
	if t.coll, err = newTargetCollection(spec, target, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, kprobeLoadError("load drops collection", err)
	}
	fail := func(err error) (*DropsTracer, error) {
		t.Close()
		return nil, err
	}
	tf, err := resolveTarget(target)
	if err != nil {
		return fail(err)
	}
	if err := writeTargetFilter(t.coll, t.coll.Maps["drops_target_pid"], tf); err != nil {
		return fail(fmt.Errorf("set drops_target_pid: %w", err))
	}
	for _, h := range dropsHooks {
		p := t.coll.Programs[h.program]
		if p == nil {
			continue
		}
		ap, _ := attachPointFor(h.program)
		attach := link.Kprobe
		if ap.Kind == AttachKindKretprobe {
			attach = link.Kretprobe
		}
		l, err := attach(ap.Name, p, nil)
		if err != nil {
			t.gap(h.missed, ap.Name, err.Error())
			continue
		}
		t.links = append(t.links, l)
	}
	t.gaps = append(t.gaps, "what is the target's is learned at kprobes on tcp_connect, security_sock_graft, inet_csk_listen_start and udp_lib_get_port; "+
		inliningGap)
	l, err := link.AttachTracing(link.TracingOptions{Program: t.coll.Programs["handle_drops"]})
	if err != nil {
		return fail(fmt.Errorf("attach skb/kfree_skb: %w", err))
	}
	t.links = append(t.links, l)
	return t, nil
}

func (t *DropsTracer) gap(missed, at, why string) {
	if missed != "" {
		t.gaps = append(t.gaps, fmt.Sprintf("%s not attached (%s), so %s are not known to be its", at, why, missed))
	}
}

// CoverageGaps is what the probe attached without.
func (t *DropsTracer) CoverageGaps() []string { return t.gaps }

// Seed adds what the target has already. What the program knows of it stays.
func (t *DropsTracer) Seed(netns uint32, conns []DropsConn, ports []DropsPort, addrs []netip.Addr) error {
	var errs error
	add := func(table string, k any, v uint32) {
		if err := t.coll.Maps[table].Update(k, v, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			errs = errors.Join(errs, fmt.Errorf("%s: %w", table, err))
		}
	}
	add("drops_netns", netns, 1)
	for _, a := range addrs {
		if !a.IsLoopback() && !a.IsUnspecified() {
			add("drops_addrs", a.As16(), netns)
		}
	}
	for _, c := range conns {
		v := dropsPortPeer
		if c.Accepted {
			v = dropsPortOwn
		}
		add("drops_conns", dropsConnKey{Peer: c.Peer.As16(), Netns: netns, Port: c.Port, PeerPort: c.PeerPort}, v)
	}
	for _, p := range ports {
		k := dropsPortKey{Netns: netns, Port: p.Port, Transport: 6}
		if p.UDP {
			k.Transport = 17
		}
		var known uint32
		eph := dropsConnKey{Netns: netns, Port: p.Port}
		switch {
		case p.Ephemeral && t.coll.Maps["drops_ports"].Lookup(k, &known) != nil:
			add("drops_conns", eph, dropsPortPeer)
		case !p.Ephemeral && !(p.UDP && t.coll.Maps["drops_conns"].Lookup(eph, &known) == nil):
			add("drops_ports", k, dropsPortOwn)
		}
	}
	return errs
}

// Drops reads the counts since the attach.
func (t *DropsTracer) Drops() ([]TargetDrop, DropsCounts, error) {
	var out []TargetDrop
	var counts DropsCounts
	var errs error
	function := dropFunctions(t.coll)
	for _, table := range []string{"drops_rows", "drops_rest"} {
		m := t.coll.Maps[table]
		if n := int(m.MaxEntries()); len(t.keys) < n {
			t.keys, t.vals = make([]dropsKey, n), make([]dropsVal, n)
		}
		var at ebpf.MapBatchCursor
		n, err := m.BatchLookup(&at, t.keys, t.vals, nil)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) { // which is: that was all
			errs = errors.Join(errs, err)
		}
		for i, k := range t.keys[:n] {
			if t.vals[i].Count > 0 { // made, and not counted yet
				out = append(out, k.drop(t.vals[i], t.reasons.name, function))
			}
		}
	}
	var lost [3]uint64
	for i := range lost {
		errs = errors.Join(errs, t.coll.Maps["drops_lost"].Lookup(uint32(i), &lost[i]))
	}
	counts.Lost, counts.Claims = [2]uint64(lost[:2]), lost[2]
	counts.LeftOut = dropsLeftOut(t.coll)
	for _, p := range t.coll.Programs {
		if st, err := p.Stats(); err == nil {
			counts.Skipped += st.RecursionMisses
		}
	}
	return out, counts, errs
}

func (t *DropsTracer) Close() error {
	if t == nil {
		return nil
	}
	var errs error
	for _, l := range t.links {
		errs = errors.Join(errs, l.Close())
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
	}
	return errs
}
