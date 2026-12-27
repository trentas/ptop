package node

import (
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	logEvery = 100 * time.Millisecond
	// logBatch is the lines read at once: a storm costs ptop so much a second
	// and no more, and what the kernel overwrites meanwhile is a loss.
	logBatch = 200
	// logFlush is as many as an answer reads for itself.
	logFlush = 4000

	maxLogRows = 1000
)

// logFile is /dev/kmsg: a line a read, and none waited for.
type logFile interface {
	Read([]byte) (int, error)
	Close() error
}

type kmsg struct {
	polled
	fd int
}

func openKmsg() (logFile, error) {
	fd, err := syscall.Open("/dev/kmsg", syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	const end = 2                                       // SEEK_END: what comes from now on
	if _, err := syscall.Seek(fd, 0, end); err != nil { // the device returns 0
		_ = syscall.Close(fd)
		return nil, err
	}
	p, err := newPolled(fd, "/dev/kmsg")
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return kmsg{p, fd}, nil
}

func (k kmsg) Read(b []byte) (int, error) { return syscall.Read(k.fd, b) }

// logLane reads the kernel's log and counts its lines by class. No text of one
// leaves it.
type logLane struct {
	every  time.Duration
	open   func() (logFile, error)
	hooked func() map[bpf.NodeHook]string // that did not attach
	// The machine's clock, and the raw one, which keeps the log's pace.
	boot, raw func() time.Duration

	mu     sync.Mutex
	file   logFile
	why    string // it cannot be read
	buf    []byte
	next   uint64        // sequence number, once one was read
	lost   uint64        // lines the kernel overwrote first
	behind bool          // there is more than the last reading took
	offset time.Duration // of the raw clock from the log's
	timed  bool
	empty  time.Duration // when it was last found so, on the raw clock: what is read next was written later
	apart  time.Duration // the machine's clock from the raw one, then
	now    time.Duration // up to when it has been read, on CLOCK_BOOTTIME
	rows   map[logRow]*bpf.NodeAggregate
	ro     map[string]wentReadonly
}

type logRow struct {
	interval time.Duration
	bpf.NodeLogCount
}

// wentReadonly is a filesystem that did, and which of the two said so: the log
// and the mount table tell most of them both.
type wentReadonly struct {
	at     time.Duration
	mounts bool
}

const sameReadonly = 30 * time.Second

func newLogLane(every time.Duration, open func() (logFile, error), hooked func() map[bpf.NodeHook]string) *logLane {
	return &logLane{every: every, open: open, hooked: hooked, boot: sinceBoot, raw: sinceBootRaw, buf: make([]byte, 8192),
		rows: map[logRow]*bpf.NodeAggregate{}, ro: map[string]wentReadonly{}}
}

// start opens the log at its end, with nothing counted.
func (l *logLane) start() (why string) {
	l.stop()
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := l.open()
	if err != nil {
		l.why = "the kernel's log cannot be read: open /dev/kmsg: " + err.Error()
		switch {
		case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
			l.why += " (CAP_SYSLOG is probably missing)"
		case errors.Is(err, syscall.ENOENT):
			l.why += " (a container has to be given the device)"
		}
		return l.why
	}
	l.file, l.why, l.now, l.empty = f, "", l.boot(), l.raw()
	l.apart = l.now - l.empty
	return ""
}

func (l *logLane) stop() {
	l.mu.Lock()
	f := l.file
	defer func() {
		l.mu.Unlock()
		if f != nil { // it waits for a read that wants mu
			_ = f.Close()
		}
	}()
	l.file, l.next, l.behind, l.timed = nil, 0, false, false
	clear(l.rows)
	clear(l.ro)
}

// read takes up to most lines, and reports whether there was any.
func (l *logLane) read(most int) (any bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return false
	}
	missing := l.hooked()
	attached := func(h bpf.NodeHook) bool { _, gone := missing[h]; return !gone }
	for range most {
		asked, raw := l.boot(), l.raw()
		n, err := l.file.Read(l.buf)
		switch {
		case errors.Is(err, syscall.EINTR), errors.Is(err, syscall.EPIPE): // overwritten: the next line's number says how many
			continue
		case errors.Is(err, syscall.EINVAL): // longer than any the kernel makes
			l.lost++
			continue
		case err != nil: // EAGAIN
			l.behind, l.now, l.empty, l.apart = false, asked, raw, asked-raw
			return any
		}
		any = true
		line, ok := parseLogLine(string(l.buf[:n]))
		if !ok {
			continue
		}
		if l.next != 0 && line.seq > l.next {
			l.lost += line.seq - l.next
		}
		l.next = line.seq + 1
		// NTP moved the machine's clock from the raw one since the line was
		// written. The larger distance is late at worst, and the log's own clock
		// was cut to a microsecond.
		at := l.time(time.Duration(line.us)*time.Microsecond, l.raw()) + max(l.apart, asked-raw) + time.Microsecond
		at = min(at, l.boot())
		l.now = max(l.now, at)
		e, counts := classLog(line, attached)
		if counts && !(e.Class == int32(fsReadonly) && l.toldReadonly(e.Device, at, false)) {
			l.count(e, at)
		}
	}
	l.behind = true
	return any
}

// time is when a line was written, on the raw clock. It was after the log was
// last found empty and before it was read, and each line narrows how far the
// two clocks are apart. The caller holds mu.
func (l *logLane) time(line, read time.Duration) time.Duration {
	if !l.timed {
		l.offset, l.timed = read-line, true
	}
	l.offset = min(max(l.offset, l.empty-line), read-line)
	return line + l.offset
}

// count counts a line. The caller holds mu.
func (l *logLane) count(e bpf.NodeLogCount, at time.Duration) {
	k := logRow{at.Truncate(l.every), e}
	a := l.rows[k]
	if a == nil && len(l.rows) >= maxLogRows {
		k.NodeLogCount = bpf.NodeLogCount{Class: e.Class, CPU: -1}
		a = l.rows[k]
	}
	if a == nil {
		a = &bpf.NodeAggregate{Kind: bpf.NodeLogLine, Interval: k.interval, First: at, Last: at, Log: k.NodeLogCount}
		l.rows[k] = a
	}
	a.Count++
	a.First, a.Last = min(a.First, at), max(a.Last, at)
}

// toldReadonly notes that a filesystem became read-only, and reports whether
// the other one had said so. The caller holds mu.
func (l *logLane) toldReadonly(device string, at time.Duration, mounts bool) bool {
	for d, w := range l.ro {
		if at-w.at > sameReadonly {
			delete(l.ro, d)
		}
	}
	if w, ok := l.ro[device]; ok && w.mounts != mounts {
		return true
	}
	l.ro[device] = wentReadonly{at, mounts}
	return false
}

// readonly counts the filesystems the mount table says became read-only.
func (l *logLane) readonly(gone []mounted, name func(string) string) {
	if len(gone) == 0 {
		return
	}
	l.read(logFlush) // the log says it first
	l.mu.Lock()
	defer l.mu.Unlock()
	at := sinceBoot()
	for _, m := range gone {
		if dev := name(m.device); !l.toldReadonly(dev, at, true) {
			l.count(bpf.NodeLogCount{Class: int32(fsReadonly), Device: dev, Filesystem: m.fs, CPU: -1}, at)
		}
	}
}

// aggregates takes the counts of the intervals that were over by done, and
// copies the rest.
func (l *logLane) aggregates(done time.Duration) (ended, open []bpf.NodeAggregate) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, a := range l.rows {
		if k.interval+l.every <= min(done, l.now) {
			ended = append(ended, *a)
			delete(l.rows, k)
		} else {
			open = append(open, *a)
		}
	}
	return ended, open
}

func (l *logLane) takeLost() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.lost
	l.lost = 0
	return n
}

// state says why the log is not read, and whether some of it was still to be.
func (l *logLane) state() (why string, behind bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.why, l.behind
}

// polled is a file that can be waited for: by Go's own poller. With a poll(2) of
// its own instead, the notice of a clock that was set came late at times.
type polled struct {
	f *os.File
	c syscall.RawConn
}

// newPolled takes a file descriptor that does not block.
func newPolled(fd int, name string) (polled, error) {
	f := os.NewFile(uintptr(fd), name)
	c, err := f.SyscallConn()
	return polled{f, c}, err
}

func (p polled) Close() error { return p.f.Close() }

// wait calls read, and again each time there is more, until it found something,
// the time is over or the file is closed. An error is of a file that cannot be
// waited for.
func (p polled) wait(most time.Duration, read func() bool) error {
	if err := p.f.SetReadDeadline(time.Now().Add(most)); err != nil {
		return err
	}
	_ = p.c.Read(func(uintptr) bool { return read() })
	return nil
}

// waitFor is wait of a file that has it. Any other is read once the time is
// over.
func (r *Recorder) waitFor(f any, most time.Duration, read func() bool) (some bool) {
	found := func() bool { some = read(); return some }
	if p, ok := f.(interface {
		wait(time.Duration, func() bool) error
	}); ok {
		if p.wait(most, found) == nil {
			return some
		}
	}
	r.pause(most)
	return found()
}

func (r *Recorder) pause(d time.Duration) {
	select {
	case <-r.stop:
	case <-time.After(d):
	}
}

func (r *Recorder) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

func (l *logLane) opened() logFile {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file
}

// watchLog reads the log until the recorder ends. It wakes for a line, so that
// the first of them is timed when it was written, and then lets them gather: a
// storm wakes it once each logEvery.
func (r *Recorder) watchLog() {
	defer r.log.stop()
	for !r.stopped() {
		if r.waitFor(r.log.opened(), logEvery, func() bool { return r.log.read(logBatch) }) {
			r.pause(logEvery)
		}
	}
}

// logged is a class's event as the log told it.
func logged(e bpf.NodeLogCount) *pb.NodeHostEvent {
	ev := &pb.NodeHostEvent{
		Class: pb.NodeHostEventClass(e.Class), Device: utf8(e.Device), Filesystem: e.Filesystem,
		Operation: e.Operation, Errno: e.Errno, Thread: utf8(e.Thread),
	}
	if e.CPU >= 0 {
		cpu := uint32(e.CPU)
		ev.Cpu = &cpu
	}
	return ev
}
