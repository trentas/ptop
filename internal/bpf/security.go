//go:build linux && ebpf

package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// secStackDepth mirrors SEC_STACK_DEPTH in programs/security.bpf.c.
const secStackDepth = 32

// secRecordSize is the on-wire size of struct sec_event (64 bytes — a multiple
// of 8, so this matches C's sizeof and the Go packed layout).
const secRecordSize = 64

// SecurityRecord is the 1:1 layout of struct sec_event in
// programs/security.bpf.c. binary.LittleEndian parses it from the ring buffer.
type SecurityRecord struct {
	TsNs         uint64
	Addr         uint64
	Len          uint64
	Kind         uint32
	Op           uint32
	Prot         uint32
	Flags        uint32
	LsmRequested uint32
	LsmDenied    uint32
	LsmAudited   uint32
	StackID      int32
	Copy         uint64 // the copy of that stack (#221), 0 for none
}

// SecurityTracer loads security.bpf.o, attaches the PROT_EXEC mmap/mprotect
// program (raw_syscalls/sys_enter, by number: #264) and the SELinux AVC
// tracepoint, filtered to the target, and exposes Next() + ResolveStack() for
// the exec-map call site.
type SecurityTracer struct {
	coll      *ebpf.Collection
	links     []link.Link
	rb        *ringbuf.Reader
	stacksMap *ebpf.Map
	copies    *StackCopies
	// Gaps say what the probe does not see on this kernel, and why (#210).
	Gaps []string
}

func OpenSecurityTracer(target Target) (*SecurityTracer, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if target.IsPID() {
		if err := refuseCompatTarget(target.PID, "security"); err != nil {
			return nil, err
		}
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	// SELinux's event is optional: absent, or refused by its layout (#210).
	spec, refusedTP, err := loadCollectionSpec(securityBPFObj, "security", "tp_selinux_audited")
	if err != nil {
		return nil, err
	}
	copies, err := prepareStackCopies(spec, target, false)
	if err != nil {
		return nil, fmt.Errorf("security: %w", err)
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load security collection: %w", err)
	}
	t := &SecurityTracer{coll: coll}

	tfMap := coll.Maps["sec_target_pid"]
	if tfMap == nil {
		t.Close()
		return nil, errors.New("sec_target_pid map missing")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, tfMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set sec_target_pid: %w", err)
	}
	if t.copies, err = openStackCopies(coll, copies); err != nil {
		t.Close()
		return nil, fmt.Errorf("security: %w", err)
	}

	attach := func(group, name, prog string) bool {
		p := coll.Programs[prog]
		if p == nil {
			return false
		}
		l, err := link.Tracepoint(group, name, p, nil)
		if err != nil {
			return false
		}
		t.links = append(t.links, l)
		return true
	}
	// The exec-map program is the core: mmap and mprotect, matched by number
	// on raw_syscalls. From 7.2 a per-syscall event's program can be skipped
	// without a trace (#261, #264).
	if !attach("raw_syscalls", "sys_enter", "handle_sec_sys_enter") {
		t.Close()
		return nil, errors.New("attach raw_syscalls/sys_enter: failed")
	}
	// LSM (SELinux AVC) is best-effort: absent on non-SELinux kernels, where
	// there is no denial to miss. Present and refused by its layout (#210),
	// the denials it would see go uncounted, and that is a gap.
	if why, ok := refusedTP["tp_selinux_audited"]; ok {
		t.Gaps = append(t.Gaps, "avc:selinux_audited not attached, so SELinux denials are not counted (refused: "+why+")")
	} else {
		attach("avc", "selinux_audited", "tp_selinux_audited")
	}

	t.stacksMap = coll.Maps["sec_stacks"]
	if t.stacksMap == nil {
		t.Close()
		return nil, errors.New("sec_stacks map missing")
	}

	evMap := coll.Maps["sec_events"]
	if evMap == nil {
		t.Close()
		return nil, errors.New("sec_events ringbuf missing")
	}
	rb, err := ringbuf.NewReader(evMap)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("security ringbuf reader: %w", err)
	}
	t.rb = rb

	return t, nil
}

// Next blocks until the next security record arrives. Returns io.EOF once the
// tracer is closed. A short/garbled record is reported as an error but keeps
// the stream open.
func (t *SecurityTracer) Next() (SecurityRecord, error) {
	var rec SecurityRecord
	if t == nil || t.rb == nil {
		return rec, io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	r, err := t.rb.Read()
	if err != nil {
		if errors.Is(err, ringbuf.ErrClosed) {
			return rec, io.EOF
		}
		return rec, err
	}
	if len(r.RawSample) < secRecordSize {
		return rec, fmt.Errorf("short security event: %d bytes", len(r.RawSample))
	}
	if err := binary.Read(bytes.NewReader(r.RawSample), binary.LittleEndian, &rec); err != nil {
		return rec, fmt.Errorf("decode security event: %w", err)
	}
	return rec, nil
}

// ResolveStack returns the user-stack frames captured for stackID (leaf first),
// trailing zero slots trimmed. A negative id (capture failed / LSM event) yields
// nil. Mirrors HeapTracer.ResolveStack.
func (t *SecurityTracer) ResolveStack(stackID int32) ([]uint64, error) {
	if stackID < 0 {
		return nil, nil
	}
	if t == nil || t.stacksMap == nil {
		return nil, errors.New("tracer not initialized")
	}
	var frames [secStackDepth]uint64
	if err := t.stacksMap.Lookup(uint32(stackID), &frames); err != nil {
		return nil, err
	}
	n := len(frames)
	for n > 0 && frames[n-1] == 0 {
		n--
	}
	return frames[:n], nil
}

// Copies is the mappings' copied stacks (#221). A record's Copy names its own,
// which is in the ring before the record is.
func (t *SecurityTracer) Copies() *StackCopies {
	if t == nil {
		return nil
	}
	return t.copies
}

func (t *SecurityTracer) Close() error {
	if t == nil {
		return nil
	}
	t.copies.close()
	if t.rb != nil {
		_ = t.rb.Close() // and kept: its reader may be between two records
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}
