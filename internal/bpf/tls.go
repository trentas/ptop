//go:build linux && ebpf

package bpf

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// TLSTracer loads tls.bpf.o and attaches uprobes on the target's libssl
// (SSL_write/SSL_read/SSL_set_fd) and a tracepoint that finds the socket of an
// SSL whose fd was never seen set (#297), exposing Next() to deliver parsed
// payload events. Capture is bounded by maxBytes (0 = metadata only).
type TLSTracer struct {
	coll    *ebpf.Collection
	links   []link.Link
	rb      *ringbuf.Reader
	lost    *ebpf.Map
	uprobes *uprobeLinker
	gaps    []string
}

// CoverageGaps is what the probe attached without, nil when it has everything.
func (t *TLSTracer) CoverageGaps() []string {
	if t == nil {
		return nil
	}
	return t.gaps
}

// AttachMode is the path the uprobes took (#218): UprobeAttachMulti,
// UprobeAttachPerf, or UprobeAttachMixed.
func (t *TLSTracer) AttachMode() string {
	if t == nil {
		return ""
	}
	return t.uprobes.mode()
}

// OpenTLSTracer resolves the target's libssl, writes the target filter + the
// capture cap, attaches the SSL uprobes (best-effort; at least one of
// SSL_write/SSL_read must attach), and opens the event ring buffer. Returns an
// error when no libssl is mapped (no OpenSSL/BoringSSL, static, or Go target),
// leaving the collector inactive.
func OpenTLSTracer(pid, maxBytes int) (*TLSTracer, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}

	libsslPath, err := resolveLibSSL(pid)
	if err != nil {
		return nil, targetReadError(fmt.Sprintf("locate libssl in pid %d", pid), err)
	}

	if err := refuseCompatTarget(pid, "tls"); err != nil {
		return nil, err
	}

	spec, refused, err := loadCollectionSpec(tlsBPFObj, "tls", tlsSocketProg)
	if err != nil {
		return nil, err
	}
	if ring := spec.Maps["tls_events"]; ring != nil {
		if err := spec.Variables["wake_bytes"].Set(uint64(ring.MaxEntries / 4)); err != nil {
			return nil, fmt.Errorf("tls: set wake_bytes: %w", err)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, kprobeLoadError("load tls collection", err)
	}
	t := &TLSTracer{coll: coll}

	targetMap := coll.Maps["tls_target_pid"]
	if targetMap == nil {
		t.Close()
		return nil, errors.New("tls_target_pid map missing")
	}
	tf, err := resolveTarget(TargetPID(pid))
	if err != nil {
		t.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		t.Close()
		return nil, fmt.Errorf("set tls_target_pid: %w", err)
	}

	// Capture cap (--tls-bytes), clamped to the buffer size. 0 = metadata only.
	cfgMap := coll.Maps["tls_cfg"]
	if cfgMap == nil {
		t.Close()
		return nil, errors.New("tls_cfg map missing")
	}
	cap32 := uint32(maxBytes)
	if maxBytes < 0 {
		cap32 = 0
	}
	// Clamp to TLS_MAX_DATA-1: the BPF side bounds the copy with a mask of
	// (TLS_MAX_DATA-1), so a cap of exactly TLS_MAX_DATA would mask to 0.
	if cap32 > tlsMaxData-1 {
		cap32 = tlsMaxData - 1
	}
	var key uint32
	if err := cfgMap.Update(&key, &cap32, ebpf.UpdateAny); err != nil {
		t.Close()
		return nil, fmt.Errorf("set tls_cfg: %w", err)
	}

	ex, err := link.OpenExecutable(libsslPath)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("open libssl %s: %w", libsslPath, err)
	}

	// The _ex calls exist from OpenSSL 1.1.1, and SSL_free in every version:
	// a library without them reads the plain calls alone (#216).
	probes := []uprobeSite{
		{sym: "SSL_write", prog: "uprobe_ssl_write"},
		{sym: "SSL_write", prog: "uretprobe_ssl_write", ret: true},
		{sym: "SSL_read", prog: "uprobe_ssl_read"},
		{sym: "SSL_read", prog: "uretprobe_ssl_read", ret: true},
		{sym: "SSL_write_ex", prog: "uprobe_ssl_write_ex"},
		{sym: "SSL_write_ex", prog: "uretprobe_ssl_write_ex", ret: true},
		{sym: "SSL_read_ex", prog: "uprobe_ssl_read_ex"},
		{sym: "SSL_read_ex", prog: "uretprobe_ssl_read_ex", ret: true},
		{sym: "SSL_set_fd", prog: "uprobe_ssl_set_fd"},
		{sym: "SSL_free", prog: "uprobe_ssl_free"},
	}
	var names []string
	for _, p := range probes {
		names = append(names, p.prog)
	}
	t.uprobes = newUprobeLinker(spec, coll, ex, pid, names...)
	var haveWrite, haveRead bool
	// As in heap.go: the loop tolerates individual failures, so the first one
	// has to be kept or the verdict below carries no reason at all.
	var attachErr error
	for _, p := range probes {
		l, err := t.uprobes.attach(p)
		if err != nil {
			// Tolerate a missing symbol (BoringSSL/version drift); we only
			// need one of SSL_write/SSL_read to be useful.
			fmt.Fprintf(os.Stderr, "warning: tls uprobe %s (%s): %v\n", p.sym, p.prog, err)
			if attachErr == nil {
				attachErr = err
			}
			continue
		}
		t.links = append(t.links, l)
		// Every call is counted at its return.
		if p.ret && strings.HasPrefix(p.sym, "SSL_write") {
			haveWrite = true
		}
		if p.ret && strings.HasPrefix(p.sym, "SSL_read") {
			haveRead = true
		}
	}
	if !haveWrite && !haveRead {
		t.Close()
		return nil, uprobeAttachError("could not attach SSL_write/SSL_read uprobes on "+libsslPath, attachErr)
	}

	// Without it every call is still counted, and an SSL whose SSL_set_fd ran
	// before the attach has no destination: a gap, not a failure.
	if why, ok := refused[tlsSocketProg]; ok {
		t.gaps = append(t.gaps, tlsNoSocketGap+": "+why)
	} else if l, err := link.Tracepoint("raw_syscalls", "sys_enter", coll.Programs[tlsSocketProg], nil); err != nil {
		t.gaps = append(t.gaps, tlsNoSocketGap+": "+err.Error())
	} else {
		t.links = append(t.links, l)
	}

	eventsMap := coll.Maps["tls_events"]
	if eventsMap == nil {
		t.Close()
		return nil, errors.New("tls_events ringbuf missing")
	}
	rb, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	t.rb = rb
	t.rb.SetDeadline(time.Now().Add(tlsPoll))
	t.lost = coll.Maps["tls_lost"]

	return t, nil
}

// tlsSocketProg finds an SSL's socket in the syscalls its calls make (#297).
const tlsSocketProg = "handle_enter_tls"

// ReadRaw reads the next record into rec, reusing its buffer, and leaves the
// bytes there: a caller that must not keep the plaintext zeroes rec.RawSample
// once it is done (#216). Returns io.EOF when the tracer is closed.
func (t *TLSTracer) ReadRaw(rec *ringbuf.Record) error {
	if t == nil || t.rb == nil {
		return io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	for {
		err := t.rb.ReadInto(rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// The poll: the records the program did not wake the reader for.
			t.rb.SetDeadline(time.Now().Add(tlsPoll))
			continue
		}
		if errors.Is(err, ringbuf.ErrClosed) {
			return io.EOF
		}
		return err
	}
}

// tlsPoll is how often the reader reads the ring when no record woke it: a
// call is read at most this long after it was made.
const tlsPoll = 50 * time.Millisecond

// Interrupt ends a blocked ReadRaw, and every later one, with io.EOF. It
// releases nothing, so it is safe while a reader runs: Close, once the
// reader has returned, does that.
func (t *TLSTracer) Interrupt() {
	if t != nil && t.rb != nil {
		_ = t.rb.Close()
	}
}

// Lost sums, over the CPUs, the calls the ring had no room for.
func (t *TLSTracer) Lost() (TLSLost, error) {
	var out TLSLost
	if t == nil || t.lost == nil {
		return out, errors.New("tls_lost map missing")
	}
	var per []TLSLost
	if err := t.lost.Lookup(uint32(0), &per); err != nil {
		return out, err
	}
	for _, l := range per {
		for d := range 2 {
			out.Calls[d] += l.Calls[d]
			out.Bytes[d] += l.Bytes[d]
		}
	}
	return out, nil
}

// Next blocks until the next TLS payload event arrives. Returns io.EOF when the
// tracer is closed; a short/garbled record is reported as an error without
// closing the stream.
func (t *TLSTracer) Next() (TLSEventRecord, error) {
	var ev TLSEventRecord
	if t == nil || t.rb == nil {
		return ev, io.EOF // nothing to read, now or later: a reader loops on any other error
	}
	var rec ringbuf.Record
	if err := t.ReadRaw(&rec); err != nil {
		return ev, err
	}
	if len(rec.RawSample) < tlsEventSize {
		return ev, fmt.Errorf("short tls event: %d bytes", len(rec.RawSample))
	}
	if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
		return ev, fmt.Errorf("decode tls event: %w", err)
	}
	return ev, nil
}

func (t *TLSTracer) Close() error {
	if t == nil {
		return nil
	}
	if t.rb != nil {
		_ = t.rb.Close() // and kept: its reader may be between two records
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	t.uprobes.close()
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}

// resolveLibSSL finds the libssl mapped into pid and returns the file path to
// attach uprobes against, preferring the target's mount-namespace view (so the
// symbol offsets match the running library). Errors when none is mapped (no
// OpenSSL/BoringSSL, statically linked, or a Go target whose crypto/tls is pure
// Go) — the caller then leaves the TLS collector inactive.
func resolveLibSSL(pid int) (string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", fmt.Errorf("open maps of %d: %w", pid, err)
	}
	defer f.Close()

	var path string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		p := strings.Join(fields[5:], " ")
		if strings.HasPrefix(filepath.Base(p), "libssl.so") {
			path = p
			break
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if path == "" {
		return "", errors.New("no libssl mapped (no OpenSSL/BoringSSL, static, or Go crypto/tls)")
	}

	rooted := fmt.Sprintf("/proc/%d/root%s", pid, path)
	if _, e := os.Stat(rooted); e == nil {
		return rooted, nil
	}
	return path, nil
}
