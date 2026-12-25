//go:build linux && ebpf

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── offcpu: where the asleep time went (#228) ──────────────────────────────
//
// Each wait is planted on a thread of its own, in a function of its own, with
// lengths drawn at random so no sampler can lock onto a period:
//
//   - a nanosleep (sleep);
//   - a blocking read on a socket (net), an epoll_wait on an eventfd (poll)
//     and a futex wait (lock), each woken by another thread after a delay;
//   - a read of a cold file (disk) and a touch of a cold mapping (fault), when
//     a directory on a disk is at hand;
//   - two burners pinned to one CPU, preempted for each other and never
//     asleep;
//   - a thread blocked in a socket read since before the attach, which the
//     kernel never sees go to sleep.
//
// The collector is graded on what it publishes: each planted wait at its own
// function, for its own reason, timed between what was asked for and what
// the waiting thread's own clock saw. The asleep time lies in between: the
// kernel ends a sleep at the wakeup, and the thread's clock also holds the
// wait for a CPU after it and the syscall's own cost.
//
// A tracer of its own, read twice, grades the one invariant the reasons rest
// on: over any span, the reasons add up to the threads probe's asleep time,
// exactly, since the kernel charges both at the same three points. Then a
// stack map shrunk to two entries, with no copies, must make a reading partial.

const offRounds = 12

// offWait is one planted wait's answer: the delays asked for, the waiting
// thread's own clock around each wait, and how many times the thread went to
// sleep in them, by its own count of voluntary switches (RUSAGE_THREAD). A
// voluntary switch is exactly a switch-out asleep, so for a wait that may or
// may not sleep (a cold read on a fast disk, a fault) the count is the answer.
// Around a call through syscall.Syscall it also counts the runtime's own
// sleep when sysmon took the P during the call and exitsyscall had to park
// (measured: 13 for 12 socket reads). The waits that sleep once by
// construction are graded against the rounds. The rest are counted calls
// (countedOffDisk and the others), with nothing the runtime can stop at
// between the two readings.
type offWait struct {
	fn         string // the planted function, as the symbolizer names it
	reason     collector.OffCPUReason
	asked, own time.Duration
	sleeps     int64
	err        error
}

// offDelay draws a wait length from [15ms, 45ms).
func offDelay() time.Duration {
	return 15*time.Millisecond + time.Duration(rand.Int64N(int64(30*time.Millisecond)))
}

func threadVoluntarySwitches() int64 {
	var ru unix.Rusage
	if unix.Getrusage(unix.RUSAGE_THREAD, &ru) != nil {
		return 0
	}
	return ru.Nvcsw
}

// timeWait runs a blocking call and adds its length, by the calling thread's
// clock, and the sleeps it took, to w.
func (w *offWait) timeWait(call func() error) error {
	v := threadVoluntarySwitches()
	t := time.Now()
	err := call()
	w.own += time.Since(t)
	w.sleeps += threadVoluntarySwitches() - v
	return err
}

// addCounted adds a counted call to w: its length by the thread's clock,
// from t, and the sleeps between its two readings.
func (w *offWait) addCounted(t time.Time, ru *[2]unix.Rusage) {
	w.own += time.Since(t)
	w.sleeps += ru[1].Nvcsw - ru[0].Nvcsw
}

// threadRusageRaw reads the calling thread's rusage with a raw syscall: no
// entersyscall, and no stack check.
//
//go:nosplit
func threadRusageRaw(ru *unix.Rusage) {
	unix.RawSyscall(unix.SYS_GETRUSAGE, unix.RUSAGE_THREAD, uintptr(unsafe.Pointer(ru)), 0)
}

// The counted calls read the thread's voluntary switches, make the planted
// call, and read them again. Nothing between the two readings has a stack
// check. The runtime marks a goroutine for preemption after 10ms on a CPU
// without a reschedule, and at a stop-the-world. The goroutine stops at its
// next stack check, and a locked thread then parks in a futex. That is a
// voluntary switch of the thread's, and no sleep of the call's. Traced on
// arm64 (7.3), inside the fault's window: morestack, goschedImpl,
// stoplockedm, futex, 1 to 5 times in 12 rounds. The planted threads block
// signals (quietThread), so nothing else can stop them there.

//go:nosplit
func countedOffDisk(ru *[2]unix.Rusage, fd int, b []byte, off int64) unix.Errno {
	threadRusageRaw(&ru[0])
	e := plantedOffDisk(fd, b, off)
	threadRusageRaw(&ru[1])
	return e
}

//go:nosplit
func countedOffSplice(ru *[2]unix.Rusage, fd, pipe int, off *int64, n int) unix.Errno {
	threadRusageRaw(&ru[0])
	e := plantedOffSplice(fd, pipe, off, n)
	threadRusageRaw(&ru[1])
	return e
}

//go:nosplit
func countedOffFault(ru *[2]unix.Rusage, m []byte, off int64) byte {
	threadRusageRaw(&ru[0])
	b := plantedOffFault(m, off)
	threadRusageRaw(&ru[1])
	return b
}

// The planted functions: each makes one blocking call, and its name is the
// site the wait must be charged to. The rounds around them are in functions
// of their own. The three a counted call makes are nosplit, and return an
// Errno: an error interface would allocate.

//go:noinline
func plantedOffSleep(ts *unix.Timespec) error { return unix.Nanosleep(ts, nil) }

//go:noinline
func plantedOffNet(fd int, b []byte) error { _, err := unix.Read(fd, b); return err }

//go:noinline
func plantedOffPoll(epfd int, ev []unix.EpollEvent) error {
	_, err := unix.EpollWait(epfd, ev, -1)
	return err
}

//go:noinline
func plantedOffLock(addr uintptr) {
	_, _, _ = unix.Syscall6(unix.SYS_FUTEX, addr, futexWaitPrivate, 0, 0, 0, 0)
}

// plantedOffDisk reads raw: no entersyscall, so nothing of the runtime's
// sleeps between the two rusage readings. The P stays held for the read,
// which on a disk is short.
//
//go:noinline
//go:nosplit
func plantedOffDisk(fd int, b []byte, off int64) unix.Errno {
	_, _, e := unix.RawSyscall6(unix.SYS_PREAD64, uintptr(fd), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(off), 0, 0)
	return e
}

// plantedOffSplice moves a page of a cold file into a pipe. splice is not a
// read: only the kernel's I/O wait flag says the sleep was the disk's.
//
//go:noinline
//go:nosplit
func plantedOffSplice(fd, pipe int, off *int64, n int) unix.Errno {
	_, _, e := unix.RawSyscall6(unix.SYS_SPLICE, uintptr(fd), uintptr(unsafe.Pointer(off)), uintptr(pipe), 0, uintptr(n), 0)
	return e
}

//go:noinline
//go:nosplit
func plantedOffFault(m []byte, off int64) byte { return m[off] }

func offSleepRounds(w *offWait) {
	for range offRounds {
		d := offDelay()
		w.asked += d
		ts := unix.NsecToTimespec(int64(d))
		if err := w.timeWait(func() error { return plantedOffSleep(&ts) }); err != nil {
			w.err = err
			return
		}
	}
}

// offSleepRoundsAgain reaches the same sleep through another caller: a stack
// of its own.
//
//go:noinline
func offSleepRoundsAgain(w *offWait) { offSleepRounds(w) }

func offNetRounds(w *offWait, rd, wr int) {
	b := make([]byte, 1)
	for range offRounds {
		d := offDelay()
		w.asked += d
		time.AfterFunc(d, func() { _, _ = unix.Write(wr, []byte{1}) })
		if err := w.timeWait(func() error { return plantedOffNet(rd, b) }); err != nil {
			w.err = err
			return
		}
	}
}

func offPollRounds(w *offWait, epfd, efd int) {
	ev := make([]unix.EpollEvent, 1)
	one := make([]byte, 8)
	binary.NativeEndian.PutUint64(one, 1)
	var drain [8]byte
	for range offRounds {
		d := offDelay()
		w.asked += d
		time.AfterFunc(d, func() { _, _ = unix.Write(efd, one) })
		if err := w.timeWait(func() error { return plantedOffPoll(epfd, ev) }); err != nil {
			w.err = err
			return
		}
		_, _ = unix.Read(efd, drain[:])
	}
}

func offLockRounds(w *offWait) {
	var word uint32
	addr := uintptr(unsafe.Pointer(&word))
	for range offRounds {
		atomic.StoreUint32(&word, 0)
		d := offDelay()
		w.asked += d
		time.AfterFunc(d, func() {
			atomic.StoreUint32(&word, 1)
			_, _, _ = unix.Syscall6(unix.SYS_FUTEX, addr, futexWakePrivate, 1, 0, 0, 0)
		})
		_ = w.timeWait(func() error {
			for atomic.LoadUint32(&word) == 0 {
				plantedOffLock(addr)
			}
			return nil
		})
	}
	runtime.KeepAlive(&word)
}

func offDiskRounds(w *offWait, fd int, size int64) {
	page := int64(os.Getpagesize())
	buf := make([]byte, page)
	for range offRounds {
		if err := unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED); err != nil {
			w.err = err
			return
		}
		off := rand.Int64N(size/page) * page
		var ru [2]unix.Rusage
		t := time.Now()
		e := countedOffDisk(&ru, fd, buf, off)
		w.addCounted(t, &ru)
		if e != 0 {
			w.err = e
			return
		}
	}
}

func offSpliceRounds(w *offWait, fd int, size int64) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		w.err = err
		return
	}
	defer unix.Close(p[0])
	defer unix.Close(p[1])
	page := int64(os.Getpagesize())
	drain := make([]byte, page)
	for range offRounds {
		if err := unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED); err != nil {
			w.err = err
			return
		}
		off := rand.Int64N(size/page) * page
		var ru [2]unix.Rusage
		t := time.Now()
		e := countedOffSplice(&ru, fd, p[1], &off, int(page))
		w.addCounted(t, &ru)
		if e != 0 {
			w.err = e
			return
		}
		_, _ = unix.Read(p[0], drain)
	}
}

var offFaultSink byte

func offFaultRounds(w *offWait, fd int, size int64) {
	page := int64(os.Getpagesize())
	for range offRounds {
		if err := unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED); err != nil {
			w.err = err
			return
		}
		m, err := unix.Mmap(fd, 0, int(size), unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			w.err = err
			return
		}
		off := rand.Int64N(size/page) * page
		var ru [2]unix.Rusage
		t := time.Now()
		offFaultSink += countedOffFault(&ru, m, off)
		w.addCounted(t, &ru)
		_ = unix.Munmap(m)
	}
}

var offBurnSink uint64

//go:noinline
func plantedOffBurn(until time.Time) uint64 {
	var acc uint64
	for time.Now().Before(until) {
		for i := 0; i < 20_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

// offDiskFile writes a file on a filesystem backed by a disk, where a read
// after FADV_DONTNEED has to wait for the device. "" when none is at hand: a
// tmpfs file is never cold.
func offDiskFile(size int64) (string, error) {
	dirs := []string{os.Getenv("PTOP_SELFTEST_DISK_DIR"), "/var/tmp"}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		var st unix.Statfs_t
		if unix.Statfs(dir, &st) != nil {
			continue
		}
		switch uint32(st.Type) {
		case unix.TMPFS_MAGIC, unix.RAMFS_MAGIC:
			continue
		}
		f, err := os.CreateTemp(dir, "ptop-offcpu-*")
		if err != nil {
			continue
		}
		buf := make([]byte, 1<<20)
		for i := range buf {
			buf[i] = byte(i * 131)
		}
		for n := int64(0); n < size && err == nil; n += int64(len(buf)) {
			_, err = f.Write(buf)
		}
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(f.Name())
			return "", err
		}
		return f.Name(), nil
	}
	return "", nil
}

// offReading is one published OffCPU value.
type offReading struct {
	v collector.OffCPU
}

func offReason(v collector.OffCPU, r collector.OffCPUReason) collector.OffCPUReasonStat {
	for _, s := range v.Reasons {
		if s.Reason == r {
			return s
		}
	}
	return collector.OffCPUReasonStat{Reason: r}
}

// offSitesOf sums a function's sites by reason.
func offSitesOf(v collector.OffCPU, fn string) map[collector.OffCPUReason]collector.OffCPUSite {
	out := map[collector.OffCPUReason]collector.OffCPUSite{}
	for _, s := range v.Sites {
		if s.Func != fn {
			continue
		}
		a := out[s.Reason]
		a.Reason, a.Syscall, a.FDClass, a.Func = s.Reason, s.Syscall, s.FDClass, s.Func
		a.Count += s.Count
		a.SumNs += s.SumNs
		out[s.Reason] = a
	}
	return out
}

func offSitesString(m map[collector.OffCPUReason]collector.OffCPUSite) string {
	if len(m) == 0 {
		return "no site"
	}
	var parts []string
	for r, s := range m {
		parts = append(parts, fmt.Sprintf("%s %s/%s %d waits %v", r, s.Syscall, s.FDClass, s.Count, time.Duration(s.SumNs).Round(10*time.Microsecond)))
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// offSigma is the two sides of the invariant, the waits still open left out:
// the classes' time read before and after every thread's closed asleep time.
// Both only grow, and the kernel charges a wait to both in one program run,
// so before ≤ asleep ≤ after holds exactly whenever the two are one total.
type offSigma struct{ before, asleep, after uint64 }

func offClassSum(tr *bpf.ThreadsTracer) (uint64, error) {
	r, err := tr.OffCPU()
	var sum uint64
	for _, c := range r.Classes {
		sum += c.SumNs
	}
	return sum, err
}

func readOffSigma(tr *bpf.ThreadsTracer) (offSigma, error) {
	var s offSigma
	var err error
	if s.before, err = offClassSum(tr); err != nil {
		return s, err
	}
	if s.asleep, err = tr.ClosedAsleepNs(); err != nil {
		return s, err
	}
	s.after, err = offClassSum(tr)
	return s, err
}

func (s offSigma) holds() bool { return s.before <= s.asleep && s.asleep <= s.after }

func (s offSigma) String() string {
	return fmt.Sprintf("%v ≤ %v ≤ %v", time.Duration(s.before), time.Duration(s.asleep), time.Duration(s.after))
}

func checkOffCPU(g *grader, pid int) {
	const axis = "offcpu"
	cpus, err := allowedCPUs()
	if err != nil || len(cpus) == 0 {
		g.broken(axis, "the CPUs this process may run on", fmt.Errorf("%v (%d CPUs)", err, len(cpus)))
		return
	}
	shared := cpus[len(cpus)-1]
	// Every planted thread is locked, and a locked thread whose goroutine
	// waits for a Go P sleeps in the kernel for the Go scheduler's reasons
	// (see checkThreads). A P for each, and for the wakers and the collector.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(len(cpus) + 12))

	const fileSize = 8 << 20
	diskPath, err := offDiskFile(fileSize)
	if err != nil {
		g.broken(axis, "a file on a disk for the disk and fault waits", err)
		return
	}
	if diskPath != "" {
		defer os.Remove(diskPath)
	}

	// The early sleeper: blocked in a socket read from before the attach.
	early, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		g.broken(axis, "a socket pair", err)
		return
	}
	defer unix.Close(early[0])
	defer unix.Close(early[1])
	var wg sync.WaitGroup
	defer wg.Wait()
	earlyTID := make(chan int, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		quietThread(func() {
			earlyTID <- unix.Gettid()
			var b [1]byte
			_, _ = unix.Read(early[0], b[:])
		})
	}()
	released := false
	release := func() {
		if !released {
			released = true
			_, _ = unix.Write(early[1], []byte{1})
		}
	}
	defer release()
	etid := <-earlyTID
	for deadline := time.Now().Add(time.Second); threadState(etid) != 'S' && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if st := threadState(etid); st != 'S' {
		g.broken(axis, "the early sleeper asleep before the attach", fmt.Errorf("its state is %q", st))
		return
	}

	c := collector.NewOffCPUEBPFCollector(nil)
	c.SetListCap(1024)
	if err := c.Start(pid); err != nil {
		g.broken(axis, "attach", err)
		return
	}
	stopped := false
	stopCollector := func() {
		if !stopped {
			stopped = true
			c.Stop()
		}
	}
	defer stopCollector()
	tr, err := bpf.OpenThreadsTracerWith(bpf.TargetPID(pid), bpf.ThreadsOptions{OffCPU: true})
	if err != nil {
		g.broken(axis, "a second tracer, for the sums", err)
		return
	}
	defer tr.Close()
	if err := tr.OffCPUErr(); err != nil {
		g.broken(axis, "the second tracer's classifier", err)
		return
	}

	var (
		mu       sync.Mutex
		readings []offReading
	)
	done, drained := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(drained)
		ch := c.Subscribe()
		for {
			select {
			case v := <-ch:
				if o, ok := v.(collector.OffCPU); ok {
					mu.Lock()
					readings = append(readings, offReading{v: o})
					mu.Unlock()
				}
			case <-done:
				return
			}
		}
	}()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(readings)
	}
	waitReadings := func(n int, within time.Duration) bool {
		for end := time.Now().Add(within); count() < n; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				return false
			}
		}
		return true
	}
	if !waitReadings(1, 5*time.Second) {
		close(done)
		<-drained
		g.broken(axis, "a first reading", errors.New("none within 5s"))
		return
	}
	base := count()

	sigA, errA := readOffSigma(tr)

	// The plants, all at once.
	plants := []*offWait{
		{fn: "main.plantedOffSleep", reason: collector.OffCPUSleep},
		{fn: "main.plantedOffNet", reason: collector.OffCPUNet},
		{fn: "main.plantedOffPoll", reason: collector.OffCPUPoll},
		{fn: "main.plantedOffLock", reason: collector.OffCPULock},
	}
	sleepW, netW, pollW, lockW := plants[0], plants[1], plants[2], plants[3]
	var diskW, spliceW, faultW *offWait
	if diskPath != "" {
		diskW = &offWait{fn: "main.plantedOffDisk", reason: collector.OffCPUDisk}
		spliceW = &offWait{fn: "main.plantedOffSplice", reason: collector.OffCPUDisk}
		faultW = &offWait{fn: "main.plantedOffFault", reason: collector.OffCPUFault}
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		g.broken(axis, "a socket pair", err)
		return
	}
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	efd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		g.broken(axis, "an eventfd", err)
		return
	}
	defer unix.Close(efd)
	epfd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		g.broken(axis, "an epoll instance", err)
		return
	}
	defer unix.Close(epfd)
	if err := unix.EpollCtl(epfd, unix.EPOLL_CTL_ADD, efd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(efd)}); err != nil {
		g.broken(axis, "watch the eventfd", err)
		return
	}
	var diskFD int
	if diskPath != "" {
		if diskFD, err = unix.Open(diskPath, unix.O_RDONLY|unix.O_CLOEXEC, 0); err != nil {
			g.broken(axis, "open the file on the disk", err)
			return
		}
		defer unix.Close(diskFD)
	}

	var pw sync.WaitGroup
	run := func(f func()) {
		pw.Add(1)
		go func() {
			defer pw.Done()
			quietThread(f)
		}()
	}
	run(func() { offSleepRounds(sleepW) })
	run(func() { offNetRounds(netW, pair[0], pair[1]) })
	run(func() { offPollRounds(pollW, epfd, efd) })
	run(func() { offLockRounds(lockW) })
	if diskW != nil {
		// One after the other: each drops the file's pages.
		run(func() {
			offDiskRounds(diskW, diskFD, fileSize)
			offSpliceRounds(spliceW, diskFD, fileSize)
			offFaultRounds(faultW, diskFD, fileSize)
		})
	}
	burnUntil := time.Now().Add(1500 * time.Millisecond)
	burnTIDs := make(chan int, 2)
	pinErrs := make([]error, 2)
	for i := range pinErrs {
		pw.Add(1)
		go func() {
			defer pw.Done()
			pinErrs[i] = onCPU(shared, func() {
				burnTIDs <- unix.Gettid()
				offBurnSink += plantedOffBurn(burnUntil)
			})
		}()
	}
	burners := []int{<-burnTIDs, <-burnTIDs}
	pw.Wait()

	sigB, errB := readOffSigma(tr)
	tot, totErr := tr.Totals()

	// Two readings whose map reads come after the plants.
	ok := waitReadings(count()+2, 5*time.Second)
	close(done)
	<-drained
	stopCollector()
	release()
	if !ok {
		g.broken(axis, "two readings after the plants", fmt.Errorf("%d readings in all", count()))
		return
	}
	for _, err := range pinErrs {
		if err != nil {
			g.broken(axis, fmt.Sprintf("pin the burners to CPU %d", shared), err)
			return
		}
	}
	for _, w := range append(append([]*offWait{}, plants...), diskW, spliceW, faultW) {
		if w != nil && w.err != nil {
			g.broken(axis, w.fn, w.err)
			return
		}
	}
	first, last := readings[base-1], readings[len(readings)-1]
	if last.v.TotalSites > len(last.v.Sites) {
		g.broken(axis, "the site census", fmt.Errorf("%d of %d sites listed", len(last.v.Sites), last.v.TotalSites))
		return
	}
	g.note(axis, "%d readings; %d sites; %d stacks lost (%v); burners on CPU %d",
		len(readings), last.v.TotalSites, last.v.StackLostCount, time.Duration(last.v.StackLostNs), shared)
	if os.Getenv("PTOP_SELFTEST_VERBOSE") != "" {
		for _, s := range last.v.Sites {
			g.note(axis, "  site %-6s %-14s %-7s %-40s %4d waits %v", s.Reason, s.Syscall, s.FDClass, s.Func, s.Count, time.Duration(s.SumNs).Round(time.Microsecond))
		}
	}

	// A wait the stack map refused is counted lost and has no site; that is
	// the reading's partial, not a wrong answer. With 16384 buckets it should
	// not happen, and when it does the shortfall must be no more than the
	// losses.
	lost := last.v.StackLostCount - first.v.StackLostCount
	timed := func(w *offWait, waits int64, syscall, fdClass string) {
		got := offSitesOf(last.v, w.fn)
		s := got[w.reason]
		want := fmt.Sprintf("%d waits, %s", waits, w.reason)
		if syscall != "" {
			want += " in " + syscall
		}
		if fdClass != "" {
			want += " on a " + fdClass
		}
		short := uint64(waits) - min(s.Count, uint64(waits))
		countOK := s.Count == uint64(waits)
		if !countOK && short > 0 && short <= lost {
			g.note(axis, "%s: %d waits short, within the %d stacks lost", w.fn, short, lost)
			countOK = true
		}
		g.check(axis, w.fn+": every sleep charged at its own function, for its reason", countOK && len(got) == 1 &&
			(syscall == "" || s.Syscall == syscall) && s.FDClass == fdClass, want, offSitesString(got))
		if short > 0 {
			return // a lost stack's time is not in the site
		}
		lo := w.asked - offRounds*2*time.Millisecond
		hi := w.own + time.Millisecond
		claim, wantT := w.fn+": asleep between the delays asked for and the thread's own clock", fmt.Sprintf("[%v, %v]", lo.Round(time.Microsecond), hi.Round(time.Microsecond))
		if w.asked == 0 {
			lo = 1
			claim, wantT = w.fn+": asleep no longer than the thread's own clock", fmt.Sprintf("(0, %v]", hi.Round(time.Microsecond))
		}
		g.check(axis, claim, time.Duration(s.SumNs) >= lo && time.Duration(s.SumNs) <= hi,
			wantT, time.Duration(s.SumNs).Round(time.Microsecond).String())
	}
	for _, w := range []*offWait{sleepW, netW, pollW} {
		if w.sleeps < offRounds {
			g.broken(axis, w.fn, fmt.Errorf("its thread slept %d times in %d waits that block", w.sleeps, offRounds))
			return
		}
	}
	timed(sleepW, offRounds, "", "")
	timed(netW, offRounds, "read", "socket")
	timed(pollW, offRounds, "", "")

	// A futex wait has no site: the lock probe has those, and the two are not
	// to be added. The reason still holds the planted waits.
	lockSites := offSitesOf(last.v, lockW.fn)
	g.check(axis, "a futex wait has no site of its own (the lock probe names it)", len(lockSites) == 0,
		"no site", offSitesString(lockSites))
	for _, s := range last.v.Sites {
		if s.Reason == collector.OffCPULock {
			g.check(axis, "no site has the lock reason", false, "none", fmt.Sprintf("%s %s", s.Func, s.Syscall))
			break
		}
	}
	l0, l1 := offReason(first.v, collector.OffCPULock), offReason(last.v, collector.OffCPULock)
	lockWaits, lockNs := sub0(l1.Count, l0.Count), time.Duration(sub0(l1.SumNs, l0.SumNs))
	lockLo := lockW.asked - offRounds*2*time.Millisecond
	g.check(axis, "the lock reason holds the planted futex waits",
		lockWaits >= uint64(lockW.sleeps) && lockNs >= lockLo,
		fmt.Sprintf("≥ %d waits, ≥ %v", lockW.sleeps, lockLo.Round(time.Millisecond)),
		fmt.Sprintf("%d waits, %v", lockWaits, lockNs.Round(time.Millisecond)))

	const diskClaim = "a cold file read, splice and page wait on the disk"
	switch {
	case diskW == nil:
		g.skip(axis, diskClaim, "no directory on a disk (tmpfs only); set PTOP_SELFTEST_DISK_DIR")
	case diskW.sleeps == 0 || spliceW.sleeps == 0 || faultW.sleeps == 0:
		g.skip(axis, diskClaim, fmt.Sprintf("the storage never made the thread wait (%d, %d and %d sleeps)",
			diskW.sleeps, spliceW.sleeps, faultW.sleeps))
	default:
		g.note(axis, "sleeps in %d rounds each: read %d, splice %d, fault %d", offRounds, diskW.sleeps, spliceW.sleeps, faultW.sleeps)
		timed(diskW, diskW.sleeps, "pread64", "file")
		timed(spliceW, spliceW.sleeps, "splice", "")
		timed(faultW, faultW.sleeps, "", "")
	}

	// Preemption is never off-CPU: the burners waited for a CPU and never
	// slept, so no wait names them. The run-queue time says the check bit.
	var runq time.Duration
	if totErr == nil {
		for _, tid := range burners {
			runq += time.Duration(tot[uint32(tid)].RunqNs)
		}
	}
	if runq < 200*time.Millisecond {
		g.broken(axis, "two burners on one CPU preempt each other", fmt.Errorf("%v in the run queue between them", runq))
	} else {
		burnSites := offSitesOf(last.v, "main.plantedOffBurn")
		g.check(axis, fmt.Sprintf("burners preempted for %v: none of it off-CPU", runq.Round(time.Millisecond)),
			len(burnSites) == 0, "no site", offSitesString(burnSites))
	}

	// Asleep since before the attach: read from /proc, the whole span.
	n0, n1 := offReason(first.v, collector.OffCPUNet), offReason(last.v, collector.OffCPUNet)
	// The readings' own stamps, not when they arrived: a reading's fold, which
	// symbolizes, runs after its counts were read.
	span := last.v.Timestamp.Sub(first.v.Timestamp)
	since := time.Duration(sub0(n1.SinceAttachNs, n0.SinceAttachNs))
	g.check(axis, "a socket read since before the attach is net, all the span long (from /proc)",
		since >= span*95/100-20*time.Millisecond && since <= span*105/100+20*time.Millisecond,
		fmt.Sprintf("%v ± 5%%", span.Round(time.Millisecond)), since.Round(time.Millisecond).String())

	// The reasons add up to the asleep time, at two moments.
	if errA != nil || errB != nil {
		g.broken(axis, "the sums", fmt.Errorf("%v %v", errA, errB))
	} else {
		grew := time.Duration(sigB.asleep - sigA.asleep)
		for _, x := range []struct {
			when string
			s    offSigma
		}{{"before the plants", sigA}, {"after them", sigB}} {
			g.check(axis, "the reasons add up to the threads' asleep time, "+x.when,
				x.s.holds(), "classes before ≤ asleep ≤ classes after", x.s.String())
		}
		g.check(axis, "the asleep time grew by the planted sleeps between the two", grew >= sleepW.asked,
			fmt.Sprintf("≥ %v", sleepW.asked.Round(time.Millisecond)), grew.Round(time.Millisecond).String())
	}

	checkOffCPUPartial(g, pid)
}

// checkOffCPUPartial shrinks the stack map to two entries, with no copies of the
// stacks to stand in for it: the waits whose stacks find no room are lost. They
// keep their reason, and the reading says it is partial. With copies nothing is
// lost, which unwindlanes grades.
func checkOffCPUPartial(g *grader, pid int) {
	const axis = "offcpu"
	restore := bpf.ShrinkOffCPUStacksForSelftest(2)
	bpf.NoTaskRegsForSelftest(true)
	c := collector.NewOffCPUEBPFCollector(nil)
	err := c.Start(pid)
	bpf.NoTaskRegsForSelftest(false)
	restore()
	if err != nil {
		g.broken(axis, "attach with a two-entry stack map", err)
		return
	}
	vals, err := collectReadings(nopStart{c}, pid, 2, 5*time.Second, func(v any) bool {
		_, ok := v.(collector.OffCPU)
		return ok
	}, func() {
		var pw sync.WaitGroup
		for _, f := range []func(*offWait){offSleepRounds, offSleepRoundsAgain} {
			pw.Add(1)
			go func() {
				defer pw.Done()
				quietThread(func() { f(&offWait{}) })
			}()
		}
		pw.Wait()
	})
	if err != nil {
		g.broken(axis, "readings with a two-entry stack map", err)
		return
	}
	var last collector.OffCPU
	for _, v := range vals {
		if o, ok := v.(collector.OffCPU); ok {
			last = o
		}
	}
	g.check(axis, "a stack the map had no room for is counted lost, and the reading is partial",
		last.Partial && last.StackLostCount > 0,
		"partial, stacks lost > 0", fmt.Sprintf("partial %v, %d lost (%v)", last.Partial, last.StackLostCount, time.Duration(last.StackLostNs)))
}

// sub0 is a - b, or 0 when b is larger.
func sub0(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// nopStart is a started collector that collectReadings may start again.
type nopStart struct{ *collector.OffCPUEBPFCollector }

func (nopStart) Start(int) error { return nil }
