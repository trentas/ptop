//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// DNSTracer loads dns.bpf.o: the DNS queries the target sends and the
// responses it reads, at the system calls that carry them (#237).
type DNSTracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	rb       *ringbuf.Reader
	counters *ebpf.Map
}

// dnsPoll is how often the reader reads the ring when no record woke it.
const dnsPoll = 50 * time.Millisecond

func OpenDNSTracer(target Target) (*DNSTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if target.IsPID() {
		if err := refuseCompatTarget(target.PID, "dns"); err != nil {
			return nil, err
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	spec, _, err := loadCollectionSpec(dnsBPFObj, "dns")
	if err != nil {
		return nil, err
	}
	ring := spec.Maps["dns_events"]
	if ring == nil {
		return nil, errors.New("dns_events ringbuf missing")
	}
	if dnsRingBytes != 0 {
		ring.MaxEntries = dnsRingBytes
	}
	wake := uint64(ring.MaxEntries / 4)
	if dnsRingBytes != 0 {
		wake = math.MaxUint64 // never: a reader woken at the first record can keep up
	}
	if err := spec.Variables["wake_bytes"].Set(wake); err != nil {
		return nil, fmt.Errorf("dns: set wake_bytes: %w", err)
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load dns collection: %w", err)
	}
	t := &DNSTracer{coll: coll, counters: coll.Maps["dns_counters"]}
	targetMap := coll.Maps["dns_target_pid"]
	if targetMap == nil || t.counters == nil {
		t.Close()
		return nil, errors.New("dns maps missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set dns_target_pid: %w", err)
	}
	if t.rb, err = ringbuf.NewReader(coll.Maps["dns_events"]); err != nil {
		t.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	t.rb.SetDeadline(time.Now().Add(dnsPoll))
	// The exit first: a call between the two attaches is then seen whole or not
	// at all.
	for _, a := range [...]struct{ event, prog string }{
		{"sys_exit", "handle_dns_exit"}, {"sys_enter", "handle_dns_enter"},
	} {
		l, err := link.Tracepoint("raw_syscalls", a.event, coll.Programs[a.prog], nil)
		if err != nil {
			t.Close()
			return nil, fmt.Errorf("attach raw_syscalls/%s: %w", a.event, err)
		}
		t.links = append(t.links, l)
	}
	return t, nil
}

// ErrDNSIdle is ReadRaw's answer when the ring is empty and was for a poll:
// everything recorded before the call has been returned.
var ErrDNSIdle = os.ErrDeadlineExceeded

// ReadRaw reads the next record into rec, reusing its buffer. It returns
// ErrDNSIdle about every 50ms while there is none, and io.EOF once
// interrupted.
func (t *DNSTracer) ReadRaw(rec *ringbuf.Record) error {
	if t == nil || t.rb == nil {
		return io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	err := t.rb.ReadInto(rec)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.rb.SetDeadline(time.Now().Add(dnsPoll))
		return ErrDNSIdle
	}
	if errors.Is(err, ringbuf.ErrClosed) {
		return io.EOF
	}
	return err
}

// Counts sums the program's own counters over the CPUs.
func (t *DNSTracer) Counts() (DNSCounts, error) {
	var out DNSCounts
	if t == nil || t.counters == nil {
		return out, errors.New("tracer not initialized")
	}
	var per []DNSCounts
	if err := t.counters.Lookup(uint32(0), &per); err != nil {
		return out, err
	}
	for _, c := range per {
		out.RingLost += c.RingLost
		out.Unread += c.Unread
		out.Encrypted += c.Encrypted
	}
	return out, nil
}

// Interrupt ends a blocked ReadRaw, and every later one, with io.EOF. It
// releases nothing: Close, once the reader has returned, does that.
func (t *DNSTracer) Interrupt() {
	if t != nil && t.rb != nil {
		_ = t.rb.Close()
	}
}

func (t *DNSTracer) Close() error {
	if t == nil {
		return nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.rb != nil {
		_ = t.rb.Close()
	}
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}

// dnsRingBytes, when not 0, is the ring's size: the selftest shrinks it to
// grade what is said of a record that had no room.
var dnsRingBytes uint32

// ShrinkDNSRingForSelftest makes the next tracer's ring one page, which its
// reader reads only every dnsPoll, until the returned function is called.
func ShrinkDNSRingForSelftest() func() {
	dnsRingBytes = uint32(os.Getpagesize())
	return func() { dnsRingBytes = 0 }
}
