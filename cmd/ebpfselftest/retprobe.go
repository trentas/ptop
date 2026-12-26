//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── retprobe: a return probe's syscall is not the target's (#336) ──────────

//go:embed testdata/retprobe.c
var retProbeSource []byte

const (
	retProbeMallocs = 3000 // one uretprobe hit each; free has none
	retProbeGetppid = 700
	retProbeErrno   = 30 // returns of -2 from a function another tracer probes
	retProbeRestart = 20 // … of -512
)

// uretprobeIsSyscall says whether this kernel enters itself through
// uretprobe(2) at a probed function's return, on x86-64 since 6.11.
func uretprobeIsSyscall() (bool, string) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return false, err.Error()
	}
	rel := unix.ByteSliceToString(u.Release[:])
	var major, minor int
	_, _ = fmt.Sscanf(rel, "%d.%d", &major, &minor)
	return runtime.GOARCH == "amd64" && (major > 6 || major == 6 && minor >= 11), runtime.GOARCH + " " + rel
}

// foreignRetProbe puts a return probe that does nothing on the program's
// planted(), as another tracer on the same target would.
func foreignRetProbe(bin string, pid int) (func(), error) {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.Kprobe, License: "GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	})
	if err != nil {
		return nil, err
	}
	exe, err := link.OpenExecutable(bin)
	if err != nil {
		_ = prog.Close()
		return nil, err
	}
	l, err := exe.Uretprobe("planted", prog, &link.UprobeOptions{PID: pid})
	if err != nil {
		_ = prog.Close()
		return nil, err
	}
	return func() { _ = l.Close(); _ = prog.Close() }, nil
}

// checkRetProbe runs a C program under the syscalls, heap and cost collectors.
// The heap probe's own count of its returns is the planted number, so a probe
// that did not fire cannot pass for one that left no trace.
func checkRetProbe(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-retprobe-")
	if err != nil {
		g.broken("retprobe", "make a work directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "retprobe", retProbeSource, []string{"-O1", "-fno-builtin",
		fmt.Sprintf("-DN_ERRNO=%d", retProbeErrno), fmt.Sprintf("-DN_RESTART=%d", retProbeRestart),
		fmt.Sprintf("-DN_MALLOC=%d", retProbeMallocs), fmt.Sprintf("-DN_GETPPID=%d", retProbeGetppid)})
	if err != nil {
		g.broken("retprobe", "build the planted program", err)
		return
	}
	cmd := exec.Command(bin)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		g.broken("retprobe", "the program's stdin", err)
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		g.broken("retprobe", "the program's stdout", err)
		return
	}
	if err := cmd.Start(); err != nil {
		g.broken("retprobe", "start the program", err)
		return
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	lines := make(chan string, 2)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	await := func(want string) error {
		select {
		case l := <-lines:
			if l != want {
				return fmt.Errorf("the program said %q, want %q", l, want)
			}
			return nil
		case <-time.After(20 * time.Second):
			return fmt.Errorf("the program did not say %q within 20s", want)
		}
	}
	if err := await("ready"); err != nil {
		g.broken("retprobe", "start the program", err)
		return
	}

	sys := collector.NewSyscallsEBPFCollector()
	rows, err := startGather(sys, cmd.Process.Pid)
	if err != nil {
		g.broken("retprobe", "attach the syscalls probe", err)
		return
	}
	heap := collector.NewHeapEBPFCollector(bpf.GoAllocDefaultSampleBytes, nil)
	if err := heap.Start(cmd.Process.Pid); err != nil {
		rows.stop()
		g.broken("retprobe", "attach the heap probe", err)
		return
	}
	defer heap.Stop()
	detach, err := foreignRetProbe(bin, cmd.Process.Pid)
	if err != nil {
		rows.stop()
		g.broken("retprobe", "attach another tracer's return probe", err)
		return
	}
	defer detach()
	cost := collector.NewCostCollector(map[string]collector.CostSource{"heap": heap}).WithTrampolines(sys.Trampolines)
	vals, err := collect(cost, cmd.Process.Pid, 2200*time.Millisecond, func() {
		if _, werr := stdin.Write([]byte("g")); werr != nil {
			g.broken("retprobe", "start the plant", werr)
			return
		}
		if werr := await("done"); werr != nil {
			g.broken("retprobe", "run the plant", werr)
		}
	})
	if err != nil {
		rows.stop()
		g.broken("retprobe", "read the cost", err)
		return
	}
	hits, err := heap.ProbeCost()
	if err != nil {
		rows.stop()
		g.broken("retprobe", "read the heap probe's hits", err)
		return
	}
	var last []collector.SyscallEvent
	for _, v := range rows.stop() {
		if s, ok := v.([]collector.SyscallEvent); ok {
			last = s
		}
	}
	var tramp *collector.TrampolineSyscalls
	for _, v := range vals {
		if cc, ok := v.(collector.CaptureCost); ok && cc.Trampolines != nil {
			tramp = cc.Trampolines
		}
	}

	g.check("retprobe", "the return probe fired once a malloc", hits.Returns == retProbeMallocs,
		fmt.Sprint(retProbeMallocs), fmt.Sprint(hits.Returns))

	// The program's own calls and no other: one write says "done". The read it
	// was blocked in at the attach was never seen to begin.
	var total uint64
	got := map[string]uint64{}
	for _, r := range last {
		total += r.Count
		got[r.Name] = r.Count
	}
	g.check("retprobe", "the program's own syscalls, exactly", got["getppid"] == retProbeGetppid && got["write"] == 1 && total == retProbeGetppid+1,
		fmt.Sprintf("getppid %d, write 1, nothing else", retProbeGetppid), sortedCounts(got))

	fast, where := uretprobeIsSyscall()
	want := uint64(0)
	if fast {
		want = retProbeMallocs + retProbeErrno + retProbeRestart
	}
	g.note("retprobe", "%s: a return probe enters by syscall: %v", where, fast)
	read := "not measured"
	if tramp != nil {
		read = fmt.Sprintf("%d in %v", tramp.Count, time.Duration(tramp.LatencyNs))
	}
	g.check("retprobe", "the probes' syscalls, ptop's and another's, counted apart whatever they returned", tramp != nil && tramp.Count == want && (want == 0) == (tramp.LatencyNs == 0),
		fmt.Sprintf("%d, timed if any", want), read)
}
