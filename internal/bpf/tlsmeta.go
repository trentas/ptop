//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// TLSMetaTracer loads tlsmeta.bpf.o: the records of the TLS handshakes the
// target makes, at the system calls that carry them (#215).
type TLSMetaTracer struct {
	coll     *ebpf.Collection
	links    []link.Link
	rb       *ringbuf.Reader
	counters *ebpf.Map
	taskRegs bool
}

// tlsMetaPoll is how often the reader reads the ring when no record woke it.
const tlsMetaPoll = 50 * time.Millisecond

func OpenTLSMetaTracer(target Target) (*TLSMetaTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if target.IsPID() {
		if err := refuseCompatTarget(target.PID, "tlsmeta"); err != nil {
			return nil, err
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	spec, _, err := loadCollectionSpec(tlsMetaBPFObj, "tlsmeta")
	if err != nil {
		return nil, err
	}
	ring := spec.Maps["tm_events"]
	if ring == nil {
		return nil, errors.New("tm_events ringbuf missing")
	}
	if tlsMetaRingBytes != 0 {
		ring.MaxEntries = tlsMetaRingBytes
	}
	if err := spec.Variables["wake_bytes"].Set(uint64(ring.MaxEntries / 4)); err != nil {
		return nil, fmt.Errorf("tlsmeta: set wake_bytes: %w", err)
	}
	// What goroutine a call is made on, for tlsverify's handshakes of Go.
	taskRegs := !noTaskRegsForSelftest &&
		features.HaveProgramHelper(ebpf.TracePoint, asm.FnGetCurrentTaskBtf) == nil &&
		features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs) == nil
	if taskRegs {
		if err := spec.Variables["tm_task_regs"].Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("tlsmeta: set tm_task_regs: %w", err)
		}
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load tlsmeta collection: %w", err)
	}
	t := &TLSMetaTracer{coll: coll, counters: coll.Maps["tm_counters"], taskRegs: taskRegs}
	targetMap := coll.Maps["tm_target_pid"]
	if targetMap == nil || t.counters == nil {
		t.Close()
		return nil, errors.New("tlsmeta maps missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set tm_target_pid: %w", err)
	}
	if t.rb, err = ringbuf.NewReader(coll.Maps["tm_events"]); err != nil {
		t.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	t.rb.SetDeadline(time.Now().Add(tlsMetaPoll))
	// The exit first: a call between the two attaches is then seen whole or not
	// at all.
	for _, a := range [...]struct{ event, prog string }{
		{"sys_exit", "handle_tlsmeta_exit"}, {"sys_enter", "handle_tlsmeta_enter"},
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

// ErrTLSMetaIdle is ReadRaw's answer when the ring is empty and was for a poll:
// everything recorded before the call has been returned.
var ErrTLSMetaIdle = os.ErrDeadlineExceeded

// ReadRaw reads the next record into rec, reusing its buffer. It returns
// ErrTLSMetaIdle about every 50ms while there is none, and io.EOF once
// interrupted.
func (t *TLSMetaTracer) ReadRaw(rec *ringbuf.Record) error {
	if t == nil || t.rb == nil {
		return io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	err := t.rb.ReadInto(rec)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.rb.SetDeadline(time.Now().Add(tlsMetaPoll))
		return ErrTLSMetaIdle
	}
	if errors.Is(err, ringbuf.ErrClosed) {
		return io.EOF
	}
	return err
}

// Counts sums the program's own counters over the CPUs.
func (t *TLSMetaTracer) Counts() (TLSMetaCounts, error) {
	var out TLSMetaCounts
	if t == nil || t.counters == nil {
		return out, errors.New("tracer not initialized")
	}
	var per []TLSMetaCounts
	if err := t.counters.Lookup(uint32(0), &per); err != nil {
		return out, err
	}
	for _, c := range per {
		out.RingLost += c.RingLost
		out.Unread += c.Unread
	}
	return out, nil
}

// Interrupt ends a blocked ReadRaw, and every later one, with io.EOF. It
// releases nothing: Close, once the reader has returned, does that.
func (t *TLSMetaTracer) Interrupt() {
	if t != nil && t.rb != nil {
		_ = t.rb.Close()
	}
}

func (t *TLSMetaTracer) Close() error {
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

// tlsMetaRingBytes, when not 0, is the ring's size: the selftest shrinks it to
// grade what is said of a record that had no room.
var tlsMetaRingBytes uint32

// ShrinkTLSMetaRingForSelftest makes the next tracer's ring one page, until the
// returned function is called.
func ShrinkTLSMetaRingForSelftest() func() {
	tlsMetaRingBytes = uint32(os.Getpagesize())
	return func() { tlsMetaRingBytes = 0 }
}
