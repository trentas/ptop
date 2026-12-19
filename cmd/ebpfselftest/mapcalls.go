//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// ─── mapcalls: every mapping call counted, none skipped (#264) ─────────────

// security.bpf.c's record kinds and ops (sec_event).
const (
	secKindExecMap = 0
	secOpMmap      = 0
	secOpMprotect  = 1
)

//go:embed testdata/mapcalls.c
var mapCallsSource []byte

// What mapcalls.c plants: each of mapCallThreads threads, released together
// mapCallRounds times, makes one mmap(PROT_EXEC), one mprotect(PROT_EXEC), one
// munmap and one brk per release.
const (
	mapCallThreads = 16
	mapCallRounds  = 100
)

// checkMapCalls grades the memory and security probes against mapcalls.c, a
// process of its own, so no Go runtime mapping is in the count. Threads woken
// together on a few CPUs are what made a per-syscall event's program skip runs
// from kernel 7.2 (#261), and both probes sat on per-syscall events.
//
// Both probes are graded at their tracers, because a skipped run is lost in
// the kernel: memory's counters read before the go and after the done (the
// collector publishes rates), security's records off its ring. The collector
// was the first grade, and 1 run in 4 of the full suite read up to 251 exec
// mappings short with no run skipped: its queue sheds per-occurrence events
// when the reader falls behind (#121), which is not this case's question.
// Both probes' programs must report no skipped run.
func checkMapCalls(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-mapcalls-")
	if err != nil {
		g.broken("mapcalls", "a build directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "mapcalls", mapCallsSource, []string{"-O1", "-pthread",
		fmt.Sprintf("-DN_THREADS=%d", mapCallThreads), fmt.Sprintf("-DN_ROUNDS=%d", mapCallRounds)})
	if err != nil {
		g.broken("mapcalls", "build the workload", err)
		return
	}

	cmd := exec.Command(bin)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		g.broken("mapcalls", "run the workload", err)
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		g.broken("mapcalls", "run the workload", err)
		return
	}
	if err := cmd.Start(); err != nil {
		g.broken("mapcalls", "run the workload", err)
		return
	}
	defer func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	lines := make(chan string, 2)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	line := func(want string) error {
		select {
		case l, ok := <-lines:
			if !ok || l != want {
				return fmt.Errorf("the program said %q, want %q (its stderr says why)", l, want)
			}
			return nil
		case <-time.After(20 * time.Second):
			return fmt.Errorf("the program did not say %q within 20s", want)
		}
	}
	if err := line("ready"); err != nil {
		g.broken("mapcalls", "the workload's start", err)
		return
	}
	child := cmd.Process.Pid

	since := lastProgramID()
	mem, err := bpf.OpenMemoryTracer(bpf.TargetPID(child))
	if err != nil {
		g.broken("mapcalls", "attach memory", err)
		return
	}
	defer mem.Close()
	sec, err := bpf.OpenSecurityTracer(bpf.TargetPID(child))
	if err != nil {
		g.broken("mapcalls", "attach security", err)
		return
	}
	var mmaps, mprotects atomic.Uint64
	read := make(chan error, 1)
	go func() {
		for {
			rec, err := sec.Next()
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				read <- err
				return
			}
			if rec.Kind != secKindExecMap {
				continue
			}
			switch rec.Op {
			case secOpMmap:
				mmaps.Add(1)
			case secOpMprotect:
				mprotects.Add(1)
			}
		}
	}()
	stopSec := func() error {
		_ = sec.Close()
		return <-read
	}
	before, err := mem.Stats()
	if err != nil {
		_ = stopSec()
		g.broken("mapcalls", "read memory's counters", err)
		return
	}
	if _, err := stdin.Write([]byte("g")); err != nil {
		_ = stopSec()
		g.broken("mapcalls", "release the workload", err)
		return
	}
	if err := line("done"); err != nil {
		_ = stopSec()
		g.broken("mapcalls", "the workload's end", err)
		return
	}
	after, err := mem.Stats()
	if err != nil {
		_ = stopSec()
		g.broken("mapcalls", "read memory's counters", err)
		return
	}
	misses, err := recursionMisses(since) // every program the two probes loaded
	if err != nil {
		_ = stopSec()
		g.broken("mapcalls", "read the probes' run statistics", err)
		return
	}

	want := uint64(mapCallThreads * mapCallRounds)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if mmaps.Load() >= want && mprotects.Load() >= want {
			break // the ring drains behind the plant
		}
	}
	if err := stopSec(); err != nil {
		g.broken("mapcalls", "read security's ring", err)
		return
	}

	count := func(name string, got uint64) {
		g.check("mapcalls", fmt.Sprintf("memory: %s calls, %d threads released together %d times", name, mapCallThreads, mapCallRounds),
			got == want, fmt.Sprintf("exactly %d", want), fmt.Sprint(got))
	}
	count("mmap", after.MmapCount-before.MmapCount)
	count("munmap", after.MunmapCount-before.MunmapCount)
	count("brk", after.BrkCount-before.BrkCount)
	m, p := mmaps.Load(), mprotects.Load()
	g.check("mapcalls", "security: an exec mapping per planted mmap(PROT_EXEC)", m == want,
		fmt.Sprintf("exactly %d", want), fmt.Sprint(m))
	g.check("mapcalls", "security: an exec mapping per planted mprotect(PROT_EXEC)", p == want,
		fmt.Sprintf("exactly %d", want), fmt.Sprint(p))

	var skipped []string
	for name, n := range misses {
		if n > 0 {
			skipped = append(skipped, fmt.Sprintf("%s %d", name, n))
		}
	}
	sort.Strings(skipped)
	if len(misses) == 0 {
		g.broken("mapcalls", "read the probes' run statistics", errors.New("no program loaded by the probes was found"))
		return
	}
	g.check("mapcalls", "the kernel skipped none of the two probes' runs (#264)", len(skipped) == 0,
		"0 recursion misses", orNone(strings.Join(skipped, ", ")))
}
