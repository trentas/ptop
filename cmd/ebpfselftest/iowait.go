//go:build linux && ebpf

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── iowait: block-I/O wait where the kernel accounts it, none where not (#204)
//
// The iowait lane reads each thread's delay accounting, which has been off by
// default since 5.14. Off, every thread reads 0, and the lane read that as a
// process that never waited. It also read the leader's figure alone, so a
// program whose I/O ran on another thread read 0 with accounting on.
//
// The case turns kernel.task_delayacct off and checks that the lane refuses,
// with the reason in the io probe. Then it turns it on and starts a child: a
// thread is accounted only if accounting was on when it was created, so the
// target must be born after. The child reads a file with O_DIRECT, on a
// thread that is not its leader, and times its reads by its own clock. The
// wait the lane integrates must be that time, less what the reads spent on a
// CPU. The sysctl is put back as it was.

const (
	iowaitSysctl  = "/proc/sys/kernel/task_delayacct"
	iowaitFileMiB = 32
	iowaitReadMiB = 1
	iowaitPlant   = 2 * time.Second
	iowaitTick    = 10 * time.Millisecond // field 42 is in USER_HZ ticks
	iowaitPeer    = "dioread:"
)

func checkIOWait(g *grader, _ int) {
	orig, err := os.ReadFile(iowaitSysctl)
	if err != nil {
		g.skip("iowait", "delay accounting", "no kernel.task_delayacct on this kernel: "+err.Error())
		return
	}
	defer func() { _ = os.WriteFile(iowaitSysctl, orig, 0) }()

	if err := os.WriteFile(iowaitSysctl, []byte("0"), 0); err != nil {
		g.broken("iowait", "turn delay accounting off", err)
		return
	}
	err = collector.NewIOWaitCollector().Start(os.Getpid())
	g.check("iowait", "accounting off: the lane refuses, naming the sysctl",
		err != nil && strings.Contains(err.Error(), "kernel.task_delayacct=0"),
		"an error naming kernel.task_delayacct=0", fmt.Sprint(err))
	s := collector.NewSet(collector.SetConfig{PID: os.Getpid(), NoEBPF: true, Disable: allBut(collector.SubsystemIO)})
	var ioProbe collector.ProbeStatus
	for _, st := range s.Probes() {
		if st.Name == collector.SubsystemIO {
			ioProbe = st
		}
	}
	s.Stop()
	g.check("iowait", "accounting off: the io probe says why it has no iowait",
		s.IOWait == nil && strings.Contains(ioProbe.Detail, "no iowait: delay accounting is off"),
		`no iowait lane, and "no iowait: delay accounting is off" in the detail`,
		fmt.Sprintf("lane running %v, detail %q", s.IOWait != nil, ioProbe.Detail))

	if err := os.WriteFile(iowaitSysctl, []byte("1"), 0); err != nil {
		g.broken("iowait", "turn delay accounting on", err)
		return
	}
	path, err := iowaitFile()
	if errors.Is(err, errNoBlockDir) {
		g.skip("iowait", "a planted wait", err.Error())
		return
	}
	if err != nil {
		g.broken("iowait", "write the file to read", err)
		return
	}
	defer os.Remove(path)

	child := peerCmd(iowaitPeer + path)
	stdin, err := child.StdinPipe()
	if err != nil {
		g.broken("iowait", "start the reader", err)
		return
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		g.broken("iowait", "start the reader", err)
		return
	}
	if err := child.Start(); err != nil {
		g.broken("iowait", "start the reader", err)
		return
	}
	defer func() { _ = stdin.Close(); _ = child.Process.Kill(); _ = child.Wait() }()
	out := bufio.NewReader(stdout)
	ready, err := out.ReadString('\n')
	if err != nil {
		g.broken("iowait", "the reader opens its file", fmt.Errorf("%q: %w", ready, err))
		return
	}
	tid, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ready, "ready ")))
	if tid == 0 || tid == child.Process.Pid {
		g.broken("iowait", "the reads run on a thread other than the leader", fmt.Errorf("reader tid %q, leader %d", ready, child.Process.Pid))
		return
	}

	lane := collector.NewIOWaitCollector()
	start := time.Now()
	var readNs int64
	vals, err := collect(lane, child.Process.Pid, 700*time.Millisecond, func() {
		if _, err := io.WriteString(stdin, "go\n"); err != nil {
			return
		}
		line, _ := out.ReadString('\n')
		readNs, _ = strconv.ParseInt(strings.TrimSpace(line), 10, 64)
	})
	if err != nil {
		g.broken("iowait", "attach to the reader", err)
		return
	}
	if readNs <= 0 {
		g.broken("iowait", "the reader times its reads", errors.New("no time reported"))
		return
	}

	// The published share times the span it covers is the wait, exactly: the
	// collector divides by the span between its own readings.
	var got time.Duration
	var readings int
	prev := start
	for _, v := range vals {
		if w, ok := v.(collector.IOWaitSample); ok {
			got += time.Duration(w.Pct / 100 * float64(w.Timestamp.Sub(prev)))
			prev = w.Timestamp
			readings++
		}
	}
	// Above: a tick for each reading. The collector bounds a thread's growth
	// by the span between its readings, plus a tick for the rounding of both
	// to the tick, and a kernel whose count runs ahead of the clock (7.3 was
	// measured adding 86 ticks in 50) reaches that bound.
	want := time.Duration(readNs)
	lo, hi := time.Duration(float64(want)*0.85)-iowaitTick, want+time.Duration(readings+1)*iowaitTick
	g.check("iowait", "a reader's wait on another thread than the leader, against its own clock",
		got >= lo && got <= hi,
		fmt.Sprintf("%v in [%v, %v]: its reads took %v, less their time on a CPU", want, lo, hi, want),
		got.Round(time.Millisecond).String())

	boot, _ := os.ReadFile("/proc/cmdline")
	booted := false
	for _, p := range strings.Fields(string(boot)) {
		booted = booted || strings.HasPrefix(p, "delayacct")
	}
	g.check("iowait", "turned on after boot: the lane says older threads read 0",
		booted == (lane.Caveat() == ""),
		fmt.Sprintf("a caveat: %v (booted with delayacct: %v)", !booted, booted), fmt.Sprintf("%q", lane.Caveat()))
}

func allBut(keep string) map[string]bool {
	off := make(map[string]bool)
	for _, name := range strings.Split(collector.KnownSubsystems(), ", ") {
		if name != keep {
			off[name] = true
		}
	}
	return off
}

var errNoBlockDir = errors.New("no writable directory on a block device: the working directory and the binary's are on tmpfs")

// iowaitFile writes the file the child reads, with data in every block: a
// hole reads as zeros with no I/O at all. tmpfs takes O_DIRECT and copies
// memory, so it is no place for it.
func iowaitFile() (string, error) {
	var dirs []string
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, wd)
	}
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	for _, dir := range dirs {
		var fs unix.Statfs_t
		if unix.Statfs(dir, &fs) != nil || fs.Type == unix.TMPFS_MAGIC || fs.Type == unix.RAMFS_MAGIC {
			continue
		}
		f, err := os.CreateTemp(dir, ".ptop-selftest-iowait-*")
		if err != nil {
			continue
		}
		buf := make([]byte, 1<<20)
		r := rand.New(rand.NewPCG(1, 2))
		for i := 0; i < iowaitFileMiB && err == nil; i++ {
			for j := range buf {
				buf[j] = byte(r.Uint32())
			}
			_, err = f.Write(buf)
		}
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(f.Name())
			return "", err
		}
		return f.Name(), nil
	}
	return "", errNoBlockDir
}

// init keeps the reader child's main goroutine on its leader thread, so the
// reads cannot land there: the lane used to read the leader alone.
func init() {
	if strings.HasPrefix(os.Getenv(peerEnv), iowaitPeer) {
		runtime.LockOSThread()
	}
}

// runIOWaitReader is the child: it opens path with O_DIRECT, says which
// thread will read, and on "go" reads 1 MiB blocks at random offsets for
// iowaitPlant, timing each read. It prints the total and waits for its
// stdin to close.
func runIOWaitReader(path string) {
	res := make(chan string)
	go func() {
		runtime.LockOSThread()
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECT, 0)
		if err != nil {
			res <- "error " + err.Error()
			return
		}
		buf, err := unix.Mmap(-1, 0, iowaitReadMiB<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
		if err != nil {
			res <- "error " + err.Error()
			return
		}
		res <- fmt.Sprintf("ready %d", unix.Gettid())
		<-res
		r := rand.New(rand.NewPCG(3, 4))
		var spent time.Duration
		for end := time.Now().Add(iowaitPlant); time.Now().Before(end); {
			off := int64(r.IntN(iowaitFileMiB/iowaitReadMiB)) * (iowaitReadMiB << 20)
			t := time.Now()
			if _, err := unix.Pread(fd, buf, off); err != nil {
				res <- "error " + err.Error()
				return
			}
			spent += time.Since(t)
		}
		res <- strconv.FormatInt(int64(spent), 10)
		// The thread lives on until the process exits. A locked goroutine
		// that returns takes its thread with it, and a thread gone before the
		// collector's next reading takes its last part-window along: up to
		// 500ms of the planted wait, depending on how the reads fell against
		// the collector's ticker.
		select {}
	}()
	fmt.Println(<-res)
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		os.Exit(1)
	}
	res <- "go"
	fmt.Println(<-res)
	_, _ = io.Copy(io.Discard, in)
	os.Exit(0)
}
