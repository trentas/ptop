//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// nodeDNS is node mode's DNS lane: a collection, a ring and a reader of its own
// (#237). A kernel that does not take it leaves the rest of node mode alone.
type nodeDNS struct {
	coll *ebpf.Collection
	spec *ebpf.CollectionSpec // coll's
	rb   *ringbuf.Reader
	rec  ringbuf.Record
}

var nodeDNSPrograms = []string{"handle_node_dns_recv", "handle_node_dns_recv6", "handle_node_dns_send", "handle_node_dns_send6"}

// nodeDNSWithout is what is missing without it.
const nodeDNSWithout = "no DNS failure is seen"

var nodeDNSLimit, nodeDNSRingBytes atomic.Uint32

// NodeDNSLimitForSelftest makes the next tracers follow every query up to n a
// second. The returned func undoes it.
func NodeDNSLimitForSelftest(n uint32) func() {
	nodeDNSLimit.Store(n)
	return func() { nodeDNSLimit.Store(0) }
}

// ShrinkNodeDNSRingForSelftest makes the next tracers' ring one page.
func ShrinkNodeDNSRingForSelftest() func() {
	nodeDNSRingBytes.Store(uint32(os.Getpagesize()))
	return func() { nodeDNSRingBytes.Store(0) }
}

// openNodeDNS loads the programs. gaps is what they may not see where they
// attach.
func openNodeDNS(view kernelView) (d *nodeDNS, gaps []string, err error) {
	spec, _, err := loadCollectionSpec(nodeDNSBPFObj, "node dns")
	if err != nil {
		return nil, nil, err
	}
	for _, name := range nodeDNSPrograms {
		ap, _ := attachPointFor(name)
		v := view.check(ap)
		if v.Refused != "" {
			return nil, nil, fmt.Errorf("%s %s: %s", ap.Kind, v.Point(), v.Refused)
		}
		for _, g := range v.Gaps {
			// The four hooks' are mostly one and the same.
			if g = "DNS queries, at the UDP functions: " + g; !slices.Contains(gaps, g) {
				gaps = append(gaps, g)
			}
		}
	}
	for variable, fn := range map[string]string{"recv_args": "udp_recvmsg", "recv6_args": "udpv6_recvmsg"} {
		var f *btf.Func
		if err := view.btf.TypeByName(fn, &f); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", fn, err)
		}
		n := len(f.Type.(*btf.FuncProto).Params)
		// sk, msg, len, noblock, flags, addr_len; without noblock since 5.19.
		if n < 4 || n > 6 {
			return nil, nil, fmt.Errorf("%s takes %d arguments, and the program knows 4 to 6", fn, n)
		}
		if err := spec.Variables[variable].Set(uint32(n)); err != nil {
			return nil, nil, err
		}
	}
	if n := nodeDNSLimit.Load(); n != 0 {
		if err := spec.Variables["dns_limit"].Set(uint64(n)); err != nil {
			return nil, nil, err
		}
	}
	ring := spec.Maps["node_dns_events"]
	if n := nodeDNSRingBytes.Load(); n != 0 {
		ring.MaxEntries = n
	}
	if err := spec.Variables["wake_bytes"].Set(uint64(ring.MaxEntries / 4)); err != nil {
		return nil, nil, err
	}
	spec.Maps[portFilterName].Contents = []ebpf.MapKV{{Key: []byte{0, 53}, Value: uint8(1)}}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Cache: view.cache})
	if err != nil {
		return nil, nil, fmt.Errorf("load: %w", err)
	}
	d = &nodeDNS{coll: coll, spec: spec}
	if d.rb, err = ringbuf.NewReader(coll.Maps["node_dns_events"]); err != nil {
		coll.Close()
		return nil, nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	d.rb.SetDeadline(time.Now().Add(nodeDNSPoll))
	return d, gaps, nil
}

// attach puts the four programs on, the reads first: an answer is then never
// missed for a query that was seen.
func (d *nodeDNS) attach() (link.Link, error) {
	var all links
	for _, name := range nodeDNSPrograms {
		l, err := attachTracing(d.coll, d.spec, name)
		if err != nil {
			_ = all.Close()
			ap, _ := attachPointFor(name)
			if errors.Is(err, ebpf.ErrNotSupported) {
				err = errors.New("this kernel has no BPF trampolines (arm64 has them since 6.4)")
			}
			return nil, fmt.Errorf("%s %s: %w", ap.Kind, ap.Name, err)
		}
		all.all = append(all.all, l)
	}
	return &all, nil
}

// links are several as one.
type links struct {
	link.Link
	all []link.Link
}

// Close takes ~0.1s a hook: the kernel waits for each trampoline's last user,
// one at a time, whoever asks at once.
func (l *links) Close() (err error) {
	for i := len(l.all) - 1; i >= 0; i-- { // the sends first
		err = errors.Join(err, l.all[i].Close())
	}
	return err
}

func (d *nodeDNS) counts() (c nodeDNSCounts) {
	if d != nil {
		_ = d.coll.Maps["node_dns_counts"].Lookup(uint32(0), &c)
	}
	return c
}

func (d *nodeDNS) skipped() (n uint64) {
	if d == nil {
		return 0
	}
	for _, p := range d.coll.Programs {
		if s, err := p.Stats(); err == nil {
			n += s.RecursionMisses
		}
	}
	return n
}

func (d *nodeDNS) close() {
	if d != nil {
		_ = d.rb.Close()
		d.coll.Close()
	}
}

// NextDNS blocks until the next DNS message: io.EOF once closed, or when this
// kernel has no such lane; ErrNodeFlushed once what a Flush found in the ring
// has been delivered; ErrNodeDNSIdle now and then. Its Question is good until
// the next call.
func (t *NodeTracer) NextDNS() (NodeDNSEvent, error) {
	if t.dns == nil {
		return NodeDNSEvent{}, io.EOF
	}
	switch err := t.dns.rb.ReadInto(&t.dns.rec); {
	case errors.Is(err, os.ErrDeadlineExceeded):
		t.dns.rb.SetDeadline(time.Now().Add(nodeDNSPoll))
		return NodeDNSEvent{}, ErrNodeDNSIdle
	case errors.Is(err, ringbuf.ErrClosed):
		return NodeDNSEvent{}, io.EOF
	case errors.Is(err, ringbuf.ErrFlushed):
		return NodeDNSEvent{}, ErrNodeFlushed
	case err != nil:
		return NodeDNSEvent{}, err
	}
	return parseNodeDNSEvent(t.dns.rec.RawSample)
}

// DNSLeftOut is how many queries were not followed, because the machine made
// more than NodeDNSLimit a second.
func (t *NodeTracer) DNSLeftOut() uint64 { return t.dns.counts().LeftOut }
