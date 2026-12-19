//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── mapcalls: every mapping call counted, none skipped (#264) ─────────────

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
// The memory probe's counters are read from its tracer, before the go and
// after the done: the collector publishes them as rates, and a skipped run is
// lost in the kernel. Security events are graded as the collector publishes
// them, one per mapping. Both probes' programs must report no skipped run.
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
	sec, err := startGather(collector.NewSecurityEBPFCollector(nil), child)
	if err != nil {
		g.broken("mapcalls", "attach security", err)
		return
	}
	before, err := mem.Stats()
	if err != nil {
		sec.stop()
		g.broken("mapcalls", "read memory's counters", err)
		return
	}
	if _, err := stdin.Write([]byte("g")); err != nil {
		sec.stop()
		g.broken("mapcalls", "release the workload", err)
		return
	}
	if err := line("done"); err != nil {
		sec.stop()
		g.broken("mapcalls", "the workload's end", err)
		return
	}
	after, err := mem.Stats()
	if err != nil {
		sec.stop()
		g.broken("mapcalls", "read memory's counters", err)
		return
	}
	misses, err := recursionMisses(since) // every program the two probes loaded
	if err != nil {
		sec.stop()
		g.broken("mapcalls", "read the probes' run statistics", err)
		return
	}

	want := uint64(mapCallThreads * mapCallRounds)
	execMaps := func(vals []any) (mmaps, mprotects uint64) {
		for _, v := range vals {
			if e, ok := v.(collector.SecurityEvent); ok && e.Kind == "exec-map" {
				switch e.Op {
				case "mmap":
					mmaps++
				case "mprotect":
					mprotects++
				}
			}
		}
		return mmaps, mprotects
	}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if m, p := execMaps(sec.snapshot()); m >= want && p >= want {
			break // the ring drains behind the plant
		}
	}
	vals := sec.stop()

	count := func(name string, got uint64) {
		g.check("mapcalls", fmt.Sprintf("memory: %s calls, %d threads released together %d times", name, mapCallThreads, mapCallRounds),
			got == want, fmt.Sprintf("exactly %d", want), fmt.Sprint(got))
	}
	count("mmap", after.MmapCount-before.MmapCount)
	count("munmap", after.MunmapCount-before.MunmapCount)
	count("brk", after.BrkCount-before.BrkCount)
	m, p := execMaps(vals)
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
