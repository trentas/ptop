//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// NodeCredTracer sees who fetches a cloud identity's credentials (#225): nodecred.bpf.o. The
// requests and the files are a collection each, so that a kernel can refuse one of them alone.
type NodeCredTracer struct {
	requests, opens *nodeCredHalf // nil: not on this kernel
	slot            uint64
}

type nodeCredHalf struct {
	coll *ebpf.Collection
	link link.Link
}

const (
	nodeCredSendProgram = "handle_node_cred_send"
	nodeCredOpenProgram = "handle_node_cred_open"
)

// OpenNodeCredTracer fails when neither of the two can be seen.
func OpenNodeCredTracer() (t *NodeCredTracer, untold NodeCredUntold, err error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, untold, fmt.Errorf("rlimit: %w", err)
	}
	send, _ := attachPointFor(nodeCredSendProgram)
	open, _ := attachPointFor(nodeCredOpenProgram)
	view, err := loadKernelView([]attachPoint{send, open})
	if err != nil {
		return nil, untold, err
	}
	names, err := nodeCredNames(NodeCredFiles)
	if err != nil {
		return nil, untold, err
	}
	var addrs, steps []ebpf.MapKV
	for i, e := range NodeCredEndpoints {
		addrs = append(addrs, ebpf.MapKV{Key: nodeCredAddr{Addr: e.Addr.As16(), Port: [2]byte{0, nodeCredHTTP}}, Value: uint32(i + 1)})
	}
	for k, s := range names {
		steps = append(steps, ebpf.MapKV{Key: k, Value: s})
	}
	t = &NodeCredTracer{}
	var rerr, oerr error
	if t.requests, rerr = openNodeCredHalf(view, send, addrFilterName, addrs, "cred_requests"); rerr != nil {
		untold.Requests = rerr.Error()
	}
	if t.opens, oerr = openNodeCredHalf(view, open, "cred_names", steps, "cred_opens"); oerr != nil {
		untold.Opens = oerr.Error()
	}
	if rerr != nil && oerr != nil {
		return nil, untold, errors.Join(rerr, oerr)
	}
	return t, untold, nil
}

func openNodeCredHalf(view kernelView, ap attachPoint, set string, entries []ebpf.MapKV, rows string) (*nodeCredHalf, error) {
	if v := view.check(ap); v.Refused != "" {
		return nil, fmt.Errorf("%s %s: %s", ap.Kind, v.Point(), v.Refused)
	}
	spec, _, err := loadCollectionSpec(nodeCredBPFObj, "node credentials")
	if err != nil {
		return nil, err
	}
	for name := range spec.Programs {
		if name != ap.Program {
			delete(spec.Programs, name)
		}
	}
	for name := range spec.Maps {
		switch name {
		case set, rows, "cred_cfg", "cred_lost":
		default:
			delete(spec.Maps, name)
		}
	}
	spec.Maps[set].Contents = entries
	h := &nodeCredHalf{}
	if h.coll, err = ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache}); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	if h.link, err = attachTracing(h.coll, spec, ap.Program); err != nil {
		h.coll.Close()
		if errors.Is(err, ebpf.ErrNotSupported) {
			err = errors.New("this kernel has no BPF trampolines (arm64 has them since 6.4)")
		}
		return nil, fmt.Errorf("%s %s: %w", ap.Kind, ap.Name, err)
	}
	return h, nil
}

func (t *NodeCredTracer) halves() (out []*nodeCredHalf) {
	for _, h := range []*nodeCredHalf{t.requests, t.opens} {
		if h != nil {
			out = append(out, h)
		}
	}
	return out
}

// Next ends the interval, and has what was seen in it.
func (t *NodeCredTracer) Next() (out NodeCredAccess, err error) {
	ended := t.slot
	t.slot++
	for _, h := range t.halves() {
		if err := h.coll.Maps["cred_cfg"].Put(uint32(0), t.slot); err != nil {
			return out, fmt.Errorf("cred_cfg: %w", err)
		}
	}
	time.Sleep(nodeRunqSettle)
	var errs []error
	if t.requests != nil {
		errs = append(errs, takeSeen(t.requests.coll.Maps["cred_requests"], func(k *nodeCredRequestKey) bool { return k.Slot <= ended }, func(k *nodeCredRequestKey, s NodeCredSeen) {
			if r, ok := k.request(s); ok {
				out.Requests = append(out.Requests, r)
			}
		}))
	}
	if t.opens != nil {
		errs = append(errs, takeSeen(t.opens.coll.Maps["cred_opens"], func(k *nodeCredOpenKey) bool { return k.Slot <= ended }, func(k *nodeCredOpenKey, s NodeCredSeen) {
			if o, ok := k.open(s); ok {
				out.Opens = append(out.Opens, o)
			}
		}))
	}
	return out, errors.Join(errs...)
}

// takeSeen reads the rows of the intervals that are over, and deletes them.
func takeSeen[K any](m *ebpf.Map, over func(*K) bool, row func(*K, NodeCredSeen)) error {
	keys := make([]K, m.MaxEntries())
	n, err := allKeys(m, keys)
	errs := []error{err}
	for i := range keys[:n] {
		k := &keys[i]
		if !over(k) {
			continue
		}
		var s NodeCredSeen
		if err := m.Lookup(k, &s); err != nil {
			errs = append(errs, err)
			continue
		}
		row(k, s)
		errs = append(errs, m.Delete(k))
	}
	return errors.Join(errs...)
}

// Lost is what is in no row, since the open.
func (t *NodeCredTracer) Lost() (sum NodeCredLost, err error) {
	for _, h := range t.halves() {
		var cpus []NodeCredLost
		if err := h.coll.Maps["cred_lost"].Lookup(uint32(0), &cpus); err != nil {
			return sum, err
		}
		for _, l := range cpus {
			sum.Requests, sum.Opens = sum.Requests+l.Requests, sum.Opens+l.Opens
		}
		for _, p := range h.coll.Programs {
			s, err := p.Stats()
			if err != nil {
				return sum, err
			}
			if h == t.requests {
				sum.Requests += s.RecursionMisses
			} else {
				sum.Opens += s.RecursionMisses
			}
		}
	}
	return sum, nil
}

func (t *NodeCredTracer) RunTime() (d time.Duration, n uint64) {
	for _, h := range t.halves() {
		hd, hn := runTime(h.coll)
		d, n = d+hd, n+hn
	}
	return d, n
}

// MapBytes is the kernel memory the maps are charged.
func (t *NodeCredTracer) MapBytes() (n uint64) {
	for _, h := range t.halves() {
		n += memlock(h.coll)
	}
	return n
}

func (t *NodeCredTracer) Close() error {
	for _, h := range t.halves() {
		_ = h.link.Close()
		h.coll.Close()
	}
	t.requests, t.opens = nil, nil
	return nil
}
