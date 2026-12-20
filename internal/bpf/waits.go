//go:build linux && ebpf

package bpf

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// WaitsTracer reads the target's threads as they are right now: a task
// iterator (programs/waits.bpf.c) that writes, for each thread, its state, the
// syscall it is in and the registers a stack walk starts from (#244). It
// attaches to nothing that fires: the program runs only when Snapshot reads
// the iterator, so it costs the target nothing between snapshots.
type WaitsTracer struct {
	coll *ebpf.Collection
	// scoped is a link that iterates the target's threads alone (6.1+), or
	// -1; it is the host-wide iterator, which the program filters, where the
	// kernel takes no process to iterate.
	scoped int
	it     *link.Iter
	caveat string
}

// OpenWaitsTracer loads the iterator for the process pid. Pid mode only: the
// iterator compares each task's pid namespace and number with the target's,
// and a cgroup has no one process to read registers of.
func OpenWaitsTracer(pid int) (*WaitsTracer, error) {
	if len(waitsBPFObj) == 0 {
		return nil, errors.New("waits: no compiled object for this architecture")
	}
	if err := refuseCompatTarget(pid, "waits"); err != nil {
		return nil, err
	}
	f, err := resolvePIDTarget(pid)
	if err != nil {
		return nil, err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(waitsBPFObj))
	if err != nil {
		return nil, fmt.Errorf("parse waits BPF object: %w", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load waits iterator: %w", err)
	}
	cfg := struct{ NsInum, Tgid uint32 }{uint32(f.Ino), f.Pid}
	if err := coll.Maps["waits_cfg"].Put(uint32(0), cfg); err != nil {
		coll.Close()
		return nil, fmt.Errorf("waits_cfg: %w", err)
	}
	prog := coll.Programs["waits_task"]
	if fd, err := linkTaskIter(prog, pid); err == nil {
		return &WaitsTracer{coll: coll, scoped: fd}, nil
	} else if !errors.Is(err, unix.E2BIG) && !errors.Is(err, unix.EINVAL) {
		coll.Close()
		return nil, fmt.Errorf("attach waits iterator to pid %d: %w", pid, err)
	}
	// A kernel before 6.1 has no task field in the iterator's link info. The
	// iterator then walks every task on the host, and the program keeps the
	// target's: the same answer, at a cost that grows with the host.
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach waits iterator: %w", err)
	}
	return &WaitsTracer{coll: coll, scoped: -1, it: it,
		caveat: "every snapshot walks every task on the host: this kernel takes no process to iterate (6.1+)"}, nil
}

// Caveat says the snapshot walks every task on the host; "" when it walks the
// target's threads alone.
func (t *WaitsTracer) Caveat() string {
	if t == nil {
		return ""
	}
	return t.caveat
}

// The bpf(2) commands and the attach type the scoped link needs. cilium/ebpf
// (v0.22) attaches an iterator with a map's link info only.
const (
	bpfLinkCreate  = 28 // BPF_LINK_CREATE
	bpfIterCreate  = 33 // BPF_ITER_CREATE
	bpfTraceIter   = 28 // BPF_TRACE_ITER
	iterLinkInfoSz = 16 // union bpf_iter_link_info
)

// linkTaskIter links the task iterator to the threads of one process, pid as
// ptop's namespace numbers it (6.1+: bpf_iter_link_info.task.pid). Before
// 6.1 the union is only a map's fd, and the kernel refuses a non-zero byte
// past it with E2BIG.
func linkTaskIter(prog *ebpf.Program, pid int) (int, error) {
	info := &[iterLinkInfoSz / 4]uint32{0, uint32(pid)} // task.tid, task.pid
	attr := struct {
		progFD     uint32
		targetFD   uint32
		attachType uint32
		flags      uint32
		iterInfo   unsafe.Pointer
		_          [8 - unsafe.Sizeof(uintptr(0))]byte
		iterInfoSz uint32
		_          uint32
	}{progFD: uint32(prog.FD()), attachType: bpfTraceIter, iterInfo: unsafe.Pointer(info), iterInfoSz: iterLinkInfoSz}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, bpfLinkCreate, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// open starts one run of the iterator.
func (t *WaitsTracer) open() (io.ReadCloser, error) {
	if t.scoped < 0 {
		return t.it.Open()
	}
	attr := struct{ linkFD, flags uint32 }{linkFD: uint32(t.scoped)}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, bpfIterCreate, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(fd, "bpf_iter"), nil
}

// Snapshot runs the iterator once and returns every thread of the target.
func (t *WaitsTracer) Snapshot() ([]WaitsTask, error) {
	if t == nil || (t.scoped < 0 && t.it == nil) {
		return nil, errors.New("waits tracer not initialized")
	}
	rc, err := t.open()
	if err != nil {
		return nil, fmt.Errorf("open waits iterator: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read waits iterator: %w", err)
	}
	return decodeWaitsTasks(data)
}

func decodeWaitsTasks(data []byte) ([]WaitsTask, error) {
	size := int(unsafe.Sizeof(WaitsTask{}))
	if len(data)%size != 0 {
		return nil, fmt.Errorf("waits iterator wrote %d bytes, not a whole number of %d-byte records", len(data), size)
	}
	out := make([]WaitsTask, len(data)/size)
	if len(out) > 0 {
		// The record is the program's struct waits_task, in this machine's
		// byte order and layout (TestWaitsTaskMatchesTheProgramsLayout): a
		// copy, not a decode by reflection, which cost microseconds a thread.
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&out[0])), len(data)), data)
	}
	return out, nil
}

// Close releases the iterator. Safe on a nil or closed tracer.
func (t *WaitsTracer) Close() error {
	if t == nil {
		return nil
	}
	if t.scoped >= 0 {
		_ = unix.Close(t.scoped)
		t.scoped = -1
	}
	if t.it != nil {
		t.it.Close()
		t.it = nil
	}
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}
