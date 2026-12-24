//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// WaitsTracer reads the target's threads as they are right now: a task
// iterator (programs/waits.bpf.c) that writes, for each thread, its state, the
// syscall it is in and the registers a stack walk starts from (#244), and a
// task_file iterator that writes each TCP socket the target holds. Neither
// attaches to anything that fires: a program runs only when a snapshot reads
// its iterator, so it costs the target nothing between snapshots.
type WaitsTracer struct {
	coll *ebpf.Collection
	// scoped is a link that iterates the target's threads alone (6.1+), or
	// -1; it is the host-wide iterator, which the program filters, where the
	// kernel takes no process to iterate.
	scoped int
	it     *link.Iter
	caveat string
	// sockets is the socket iterator's link, scoped to the target's files, or
	// -1 with socketsErr saying why. It is never host-wide: that would walk
	// every fd on the host once a second.
	sockets    int
	socketsErr string
}

// unscopedWaits makes the tracer take the path of a kernel before 6.1.
var unscopedWaits atomic.Bool

// UnscopedWaitsForSelftest makes every waits tracer opened from now on link
// its iterators as a kernel before 6.1 would let it, until restore is called:
// the threads host-wide, and no sockets. No CI kernel takes that path. The
// selftest's waits case is its one caller.
func UnscopedWaitsForSelftest() (restore func()) {
	unscopedWaits.Store(true)
	return func() { unscopedWaits.Store(false) }
}

// waitsSocketsMinKernel is what the socket list needs: a task_file iterator
// linked to one process.
const waitsSocketsMinKernel = "6.1"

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
	spec, _, err := loadCollectionSpec(waitsBPFObj, "waits")
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load waits iterator: %w", needsTaskPtRegs(err))
	}
	cfg := struct{ NsInum, Tgid uint32 }{uint32(f.Ino), f.Pid}
	if err := coll.Maps["waits_cfg"].Put(uint32(0), cfg); err != nil {
		coll.Close()
		return nil, fmt.Errorf("waits_cfg: %w", err)
	}
	prog := coll.Programs["waits_task"]
	fd, err := -1, error(unix.E2BIG)
	if !unscopedWaits.Load() {
		fd, err = linkTaskIter(prog, pid)
	}
	if err == nil {
		t := &WaitsTracer{coll: coll, scoped: fd, sockets: -1}
		if sfd, err := linkTaskIter(coll.Programs["waits_sock"], pid); err == nil {
			t.sockets = sfd
		} else {
			t.socketsErr = fmt.Sprintf("attach the socket iterator to pid %d: %v", pid, err)
		}
		return t, nil
	} else if !errors.Is(err, unix.E2BIG) && !errors.Is(err, unix.EINVAL) {
		coll.Close()
		return nil, fmt.Errorf("attach waits iterator to pid %d: %w", pid, err)
	}
	// A kernel before 6.1 has no task field in the iterator's link info. The
	// iterator then walks every task on the host, and the program keeps the
	// target's: the same answer, at a cost that grows with the host. The
	// sockets are left out: their iterator would walk every fd on the host.
	it, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach waits iterator: %w", err)
	}
	return &WaitsTracer{coll: coll, scoped: -1, it: it, sockets: -1,
		socketsErr: "unsupported: the socket list needs a kernel that links an iterator to one process (" + waitsSocketsMinKernel + "+)",
		caveat:     "every snapshot walks every task on the host: this kernel takes no process to iterate (6.1+)"}, nil
}

// SocketsError says why a snapshot has no socket list; "" when it has one.
func (t *WaitsTracer) SocketsError() string {
	if t == nil {
		return "waits tracer not initialized"
	}
	return t.socketsErr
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

// open starts one run of the thread iterator.
func (t *WaitsTracer) open() (io.ReadCloser, error) {
	if t.scoped < 0 {
		return t.it.Open()
	}
	return openIterLink(t.scoped)
}

// openIterLink starts one run of an iterator linked by linkTaskIter.
func openIterLink(linkFD int) (io.ReadCloser, error) {
	attr := struct{ linkFD, flags uint32 }{linkFD: uint32(linkFD)}
	fd, _, errno := unix.Syscall(unix.SYS_BPF, bpfIterCreate, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(fd, "bpf_iter"), nil
}

// Sockets runs the socket iterator once and returns every TCP socket the
// target holds an fd to, one record an fd. An error when the tracer has no
// socket iterator (SocketsError).
func (t *WaitsTracer) Sockets() ([]WaitsSock, error) {
	if t == nil || t.sockets < 0 {
		return nil, errors.New(t.SocketsError())
	}
	rc, err := openIterLink(t.sockets)
	if err != nil {
		return nil, fmt.Errorf("open socket iterator: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read socket iterator: %w", err)
	}
	return decodeRecords[WaitsSock](data, "socket")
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
	return decodeRecords[WaitsTask](data, "waits")
}

// decodeRecords copies an iterator's output into its records. A record is
// the program's struct, in this machine's byte order and layout
// (TestWaitsTaskMatchesTheProgramsLayout, TestWaitsSockMatchesTheProgramsLayout):
// a copy, not a decode by reflection, which cost microseconds a thread.
func decodeRecords[T any](data []byte, what string) ([]T, error) {
	var zero T
	size := int(unsafe.Sizeof(zero))
	if len(data)%size != 0 {
		return nil, fmt.Errorf("%s iterator wrote %d bytes, not a whole number of %d-byte records", what, len(data), size)
	}
	out := make([]T, len(data)/size)
	if len(out) > 0 {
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
	if t.sockets >= 0 {
		_ = unix.Close(t.sockets)
		t.sockets = -1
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
