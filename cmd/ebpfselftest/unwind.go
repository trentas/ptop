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
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	"github.com/trentas/ptop/pkg/symbol"
)

//go:embed testdata/unwind.c
var unwindSource []byte

//go:embed testdata/unwind_cxx.cc
var unwindCxxSource []byte

// unwindFlags build the fixture as most shipped C is built: optimised, no
// frame pointers, .eh_frame kept (the default on both architectures). Nothing
// is inlined, merged or turned into a tail call, so each planted function is
// a frame of its own.
var unwindFlags = []string{
	"-O2", "-fomit-frame-pointer", "-fno-optimize-sibling-calls", "-fno-ipa-icf",
	"-fasynchronous-unwind-tables", "-pthread", "-Wl,--build-id=sha1",
}

// unwindRun is what one run of the fixture published.
type unwindRun struct {
	total, unresolved uint64
	states            collector.SymbolStateCounts
	ends              collector.StackEndCounts
	sites             map[string]collector.CPUSite // the leaf's site from the window it took the most samples in
	byModule          map[string]collector.CPUSite // the same, for sites with no function
	// cpu is the fixture's own CPU time over the capture, from /proc, and hz
	// the rate the sampler achieved, window-weighted: together, how many
	// samples should have found it running.
	cpu time.Duration
	hz  float64
}

// checkUnwind grades the CPU profile's stacks against a fixture built without
// frame pointers (#221). Each planted stack is known before it is sampled:
//
//   - a chain of four levels under a thread function: the whole chain,
//     complete, each frame symbolized;
//   - a comparator qsort calls: the chain through libc's own frames;
//   - a recursion 200 deep: cut, and said to be cut, never complete;
//   - reads of /dev/zero: kernel-mode samples, unwound from the registers the
//     task saved entering the kernel;
//   - in C++, a chain whose every caller has a cleanup, under a thread
//     std::thread started: through libstdc++'s frames, each caller's FDE
//     under a CIE with a personality routine.
//
// Then the controls. The frame-pointer walk alone must lose the chain, which
// shows the fixture keeps no frame pointers and the grade above is the
// unwinder's. A kernel without bpf_task_pt_regs must take the kernel's walk
// for the kernel-mode samples, and say so. And the fixture stripped must name
// its frames by module, offset and build-id, its stack still whole.
func checkUnwind(g *grader, _ int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-unwind-")
	if err != nil {
		g.broken("unwind", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "unwind", unwindSource, append([]string{"-g"}, unwindFlags...))
	if err != nil {
		g.broken("unwind", "build the fixture", err)
		return
	}

	r, err := runUnwind(bin, "chain,libc,deep,kernel", 3*time.Second)
	if err != nil {
		g.broken("unwind", "run the fixture", err)
		return
	}
	checkUnwindCensus(g, r)
	// The sampler must find the fixture running as often as it ran. A reader
	// woken by every record was put on another CPU just as that CPU's sample
	// fired, and was what the sample found: 83 to 84% of the samples a target
	// at 395.7% of 4 CPUs should have drawn.
	want := r.hz * r.cpu.Seconds()
	g.check("unwind", "samples of the fixture against its CPU time × the achieved rate",
		want > 0 && float64(r.total) >= want*0.92 && float64(r.total) <= want*1.08,
		fmt.Sprintf("%.0f ±8%% (%.2fs of CPU at %.1fHz)", want, r.cpu.Seconds(), r.hz), fmt.Sprint(r.total))

	chain := []string{"burn_chain", "level_d", "level_c", "level_b", "level_a", "chain_thread"}
	if s, ok := r.sites["burn_chain"]; g.check("unwind", "a site for the chain's leaf", ok, "burn_chain", siteNames(r)) {
		fs := frameFuncs(s.Stack)
		g.check("unwind", "the chain, from the leaf, with no frame pointers", hasPrefix(fs, chain),
			strings.Join(chain, " < "), strings.Join(fs, " < "))
		g.check("unwind", "the chain's stack ends at the thread's start", s.StackEnd == symbol.StackComplete,
			"complete", s.StackEnd.String())
		g.check("unwind", "the chain's leaf is named with its line", s.State == symbol.StateSymbolized && s.Line > 0,
			"symbolized", fmt.Sprintf("%s, %s:%d", s.State, s.File, s.Line))
	}
	if s, ok := r.sites["cmp_burn"]; g.check("unwind", "a site for qsort's comparator", ok, "cmp_burn", siteNames(r)) {
		fs := frameFuncs(s.Stack)
		at := slices.Index(fs, "through_libc")
		inLibc := 0
		for i := 1; at > 0 && i < at; i++ {
			if strings.HasPrefix(s.Stack[i].Module, "libc") {
				inLibc++
			}
		}
		g.check("unwind", "the comparator's caller, through libc's frames", len(fs) > 0 && fs[0] == "cmp_burn" && at > 1 && inLibc > 0 &&
			slices.Index(fs, "libc_thread") > at,
			"cmp_burn < libc… < through_libc < libc_thread", fmt.Sprintf("%s (%d in libc)", strings.Join(fs, " < "), inLibc))
		g.check("unwind", "the comparator's stack ends at the thread's start", s.StackEnd == symbol.StackComplete,
			"complete", s.StackEnd.String())
	}
	if s, ok := r.sites["burn_deep"]; g.check("unwind", "a site for the recursion's leaf", ok, "burn_deep", siteNames(r)) {
		fs := frameFuncs(s.Stack)
		deep := len(fs) == collector.CPUSiteStackFrames && fs[0] == "burn_deep"
		for _, f := range fs[min(1, len(fs)):] {
			deep = deep && f == "recurse"
		}
		g.check("unwind", "the recursion's stack on the stream", deep,
			fmt.Sprintf("burn_deep < recurse × %d", collector.CPUSiteStackFrames-1), fmt.Sprintf("%d frames: %s", len(fs), strings.Join(fs[:min(4, len(fs))], " < ")))
		g.check("unwind", "201 frames deep reads as cut, not complete",
			(s.StackEnd == symbol.StackDepth || s.StackEnd == symbol.StackCopy) && s.StackDepth >= 64,
			"depth or copy, ≥ 64 frames", fmt.Sprintf("%s, %d frames", s.StackEnd, s.StackDepth))
	}
	// The reads' leaf is in libc's syscall wrappers, which glibc 2.41 made
	// local symbols (__syscall_cancel_arch), and read(2) reaches them by a
	// tail call, so it is on no stack: the site is found by its stack.
	if s, ok := r.through("read_zero"); g.check("unwind", "a site whose stack holds the reads of /dev/zero", ok, "… < read_zero", siteNames(r)) {
		fs := frameFuncs(s.Stack)
		at := slices.Index(fs, "read_zero")
		g.check("unwind", "a kernel-mode sample's stack, from the registers the task saved",
			s.KernelSamples*10 >= s.Samples*8 && at > 0 && strings.HasPrefix(s.Stack[0].Module, "libc") &&
				slices.Index(fs, "kernel_thread") == at+1 && s.StackEnd == symbol.StackComplete,
			"≥ 80% kernel-mode, libc… < read_zero < kernel_thread, complete",
			fmt.Sprintf("%d of %d kernel-mode, %s, %s", s.KernelSamples, s.Samples, strings.Join(fs, " < "), s.StackEnd))
	}
	g.check("unwind", "no stack taken by the kernel's frame-pointer walk", r.ends.FramePointers == 0,
		"0", fmt.Sprint(r.ends.FramePointers))

	// C++: the chain's callers each keep a std::string, so their FDEs are
	// under a "zPLR" CIE, and the thread starts in libstdc++.
	cxx, err := buildCXX(dir, "unwind_cxx", unwindCxxSource, append([]string{"-g"}, unwindFlags...))
	if err != nil {
		g.broken("unwind", "build the C++ fixture", err)
		return
	}
	xr, err := runUnwind(cxx, "cxx", 2*time.Second)
	if err != nil {
		g.broken("unwind", "run the C++ fixture", err)
		return
	}
	xchain := []string{"cxx_burn", "cxx_level_b", "cxx_level_a", "cxx_thread_main"}
	if s, ok := xr.sites["cxx_burn"]; g.check("unwind", "C++: a site for the chain's leaf", ok, "cxx_burn", siteNames(xr)) {
		fs := frameFuncs(s.Stack)
		inStd := 0
		for _, f := range s.Stack[min(len(xchain), len(s.Stack)):] {
			if strings.HasPrefix(f.Module, "libstdc++") {
				inStd++
			}
		}
		g.check("unwind", "C++: the chain through every caller's cleanup, then libstdc++'s frames",
			hasPrefix(fs, xchain) && inStd > 0,
			strings.Join(xchain, " < ")+" < libstdc++…",
			fmt.Sprintf("%s (%d in libstdc++)", strings.Join(fs, " < "), inStd))
		g.check("unwind", "C++: the stack ends at the thread's start", s.StackEnd == symbol.StackComplete,
			"complete", s.StackEnd.String())
	}
	checkUnwindCensus(g, xr)

	// The frame-pointer walk alone, as the kernel's own: it must lose the
	// chain, or the fixture keeps frame pointers and the grades above say
	// nothing about the unwinder.
	collector.UnwindFramePointersOnlyForSelftest(true)
	fp, err := runUnwind(bin, "chain", 2*time.Second)
	collector.UnwindFramePointersOnlyForSelftest(false)
	if err != nil {
		g.broken("unwind", "run the fixture, frame pointers only", err)
		return
	}
	if s, ok := fp.sites["burn_chain"]; g.check("unwind", "frame pointers only: a site for the chain's leaf", ok, "burn_chain", siteNames(fp)) {
		fs := frameFuncs(s.Stack)
		g.check("unwind", "frame pointers only: the chain is lost (control)", !hasPrefix(fs, chain),
			"not "+strings.Join(chain, " < "), strings.Join(fs, " < "))
	}

	// A kernel without bpf_task_pt_regs: the kernel-mode samples take the
	// kernel's frame-pointer walk, and their end says so.
	bpf.NoTaskRegsForSelftest(true)
	kr, err := runUnwind(bin, "kernel", 2*time.Second)
	bpf.NoTaskRegsForSelftest(false)
	if err != nil {
		g.broken("unwind", "run the fixture, no task registers", err)
		return
	}
	if s, ok := kr.through("read_zero"); g.check("unwind", "no task registers: a site for the reads", ok, "… < read_zero", siteNames(kr)) {
		g.check("unwind", "no task registers: the reads' stack is the kernel's walk", s.StackEnd == symbol.StackFramePointers,
			"frame_pointers", s.StackEnd.String())
	}
	g.check("unwind", "no task registers: stacks counted as the kernel's walk", kr.ends.FramePointers > 0,
		"> 0", fmt.Sprint(kr.ends.FramePointers))
	checkUnwindCensus(g, kr)

	// Stripped: no symbol for any of the fixture's own functions, so its
	// frames are a module, an offset and a build-id. .eh_frame is kept by
	// strip, so the stack is as deep as before.
	stripped, err := buildC(dir, "unwind-stripped", unwindSource, append([]string{"-s"}, unwindFlags...))
	if err != nil {
		g.broken("unwind", "build the fixture stripped", err)
		return
	}
	wantID, err := fileBuildID(stripped)
	if err != nil {
		g.broken("unwind", "read the stripped fixture's build-id", err)
		return
	}
	sr, err := runUnwind(stripped, "chain", 2*time.Second)
	if err != nil {
		g.broken("unwind", "run the stripped fixture", err)
		return
	}
	s, ok := sr.byModule["unwind-stripped"]
	if !g.check("unwind", "stripped: a site by module", ok, "unwind-stripped", siteNames(sr)) {
		return
	}
	g.check("unwind", "stripped: the leaf is a module and an offset", s.State == symbol.StateModuleOffset && s.Func == "",
		"module_offset", fmt.Sprintf("%s, func %q", s.State, s.Func))
	own, named := 0, true
	for _, f := range s.Stack {
		if f.Module == "unwind-stripped" {
			own++
			named = named && f.State() == symbol.StateModuleOffset && f.BuildID == wantID && wantID != ""
		}
	}
	// The leaf and the five frames above it in the fixture, all its own.
	g.check("unwind", "stripped: the chain's six frames, each by module, offset and build-id", own >= 6 && named,
		fmt.Sprintf("6 frames, build-id %s", wantID), fmt.Sprintf("%d frames, each named so: %v", own, named))
	g.check("unwind", "stripped: the stack ends at the thread's start", s.StackEnd == symbol.StackComplete,
		"complete", s.StackEnd.String())
	checkUnwindCensus(g, sr)
	checkUnwindGo(g)
}

// ─── Go: frame pointers, and no .eh_frame ───────────────────────────────────
//
// On arm64 Go keeps its frame record under the stack pointer, which the unwinder
// took for another stack's: every stack of a Go program was its leaf. The
// program is this binary, with a chain whose leaf keeps a frame and one whose
// leaf keeps none. That one's caller is in no frame record; on arm64 the link
// register has it.

const unwindGoPeer = "unwindgo:"

var unwindGoSink uint64

//go:noinline
func goBurnFramed(n uint64) uint64 {
	var b [64]uint64
	for i := range n {
		b[i%64] += i * i
	}
	return b[n%64] + goBurnBare(1)
}

// goBurnBare calls nothing and keeps nothing on the stack.
//
//go:noinline
func goBurnBare(n uint64) uint64 {
	x := n
	for i := range n {
		x = x*31 + i
	}
	return x
}

//go:noinline
func goFramedCaller() uint64 { return goBurnFramed(1<<16) + 1 }

//go:noinline
func goBareCaller() uint64 { return goBurnBare(1<<16) + 1 }

//go:noinline
func goBurnBoth() { unwindGoSink += goFramedCaller() + goBareCaller() }

func runUnwindGo() {
	fmt.Println("ready")
	_, _ = os.Stdin.Read(make([]byte, 1))
	ms, _ := strconv.Atoi(os.Args[2])
	for end := time.Now().Add(time.Duration(ms) * time.Millisecond); time.Now().Before(end); {
		goBurnBoth()
	}
	fmt.Println("done")
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

func checkUnwindGo(g *grader) {
	r, err := runUnwind("/proc/self/exe", "go", 2*time.Second, peerEnv+"="+unwindGoPeer)
	if err != nil {
		g.broken("unwind", "run the Go program", err)
		return
	}
	bare := []string{"main.goBurnBare", "main.goBareCaller", "main.goBurnBoth"}
	if runtime.GOARCH != "arm64" {
		// No register names the caller of a leaf with no frame there.
		bare = bare[:1]
	}
	for _, chain := range [][]string{{"main.goBurnFramed", "main.goFramedCaller", "main.goBurnBoth"}, bare} {
		s, ok := r.sites[chain[0]]
		if !g.check("unwind", "Go: a site for "+chain[0], ok, chain[0], siteNames(r)) {
			continue
		}
		fs := frameFuncs(s.Stack)
		g.check("unwind", "Go: its callers, to the program's start", hasPrefix(fs, chain) && slices.Contains(fs, "runtime.main") && s.StackEnd == symbol.StackComplete,
			strings.Join(chain, " < ")+" … < runtime.main, complete", strings.Join(fs, " < ")+", "+s.StackEnd.String())
	}
	g.check("unwind", "Go: nearly every stack is whole", r.total > 0 && r.ends.Complete*100 >= r.total*97,
		fmt.Sprintf("≥ 97%% of %d", r.total), fmt.Sprint(r.ends.Complete))
	checkUnwindCensus(g, r)
}

// buildCXX compiles source as dir/name with the first C++ compiler found.
// None is a failure of the case, as no C compiler is one of heap's.
func buildCXX(dir, name string, source []byte, flags []string) (string, error) {
	src := filepath.Join(dir, name+".cc")
	if err := os.WriteFile(src, source, 0o600); err != nil {
		return "", err
	}
	for _, cxx := range []string{os.Getenv("CXX"), "c++", "g++", "clang++"} {
		if cxx == "" {
			continue
		}
		p, err := exec.LookPath(cxx)
		if err != nil {
			continue
		}
		bin := filepath.Join(dir, name)
		args := append(append([]string{}, flags...), "-o", bin, src)
		if out, err := exec.Command(p, args...).CombinedOutput(); err != nil {
			return "", fmt.Errorf("%s: %w: %s", filepath.Base(p), err, strings.TrimSpace(string(out)))
		}
		return bin, nil
	}
	return "", errors.New("no C++ compiler on PATH (tried $CXX, c++, g++, clang++)")
}

// checkUnwindCensus grades the counts every profile carries: each sums to its
// total, and the unresolved leaves are the profile's unresolved samples.
func checkUnwindCensus(g *grader, r unwindRun) {
	st := r.states.Symbolized + r.states.FunctionOnly + r.states.ModuleOffset + r.states.Unresolved
	e := r.ends
	ends := e.Complete + e.Depth + e.Copy + e.Lost + e.NotCaptured + e.FramePointers
	g.check("unwind", "leaf states and stack ends each sum to the samples, unresolved twice the same",
		r.total > 0 && st == r.total && ends == r.total && r.states.Unresolved == r.unresolved,
		fmt.Sprintf("%d, %d, %d", r.total, r.total, r.unresolved),
		fmt.Sprintf("%d, %d, %d (%+v)", st, ends, r.states.Unresolved, e))
}

// runUnwind runs the fixture's modes for d under the CPU profile, and keeps
// what the collector published until two readings after the fixture is done.
func runUnwind(bin, modes string, d time.Duration, env ...string) (unwindRun, error) {
	out := unwindRun{sites: map[string]collector.CPUSite{}, byModule: map[string]collector.CPUSite{}}
	cmd := exec.Command(bin, modes, fmt.Sprint(d.Milliseconds()))
	cmd.Env = append(os.Environ(), env...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return out, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return out, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return out, err
	}
	defer func() {
		stdin.Close()
		_ = cmd.Wait()
	}()
	lines := bufio.NewScanner(stdout)
	expect := func(want string) error {
		if !lines.Scan() {
			return fmt.Errorf("%s: no %q: %v", filepath.Base(bin), want, lines.Err())
		}
		if got := lines.Text(); got != want {
			return fmt.Errorf("%s: %q, want %q", filepath.Base(bin), got, want)
		}
		return nil
	}
	if err := expect("ready"); err != nil {
		return out, err
	}

	c := collector.NewCPUProfEBPFCollector(bpf.CPUProfDefaultHz, nil)
	c.SetListCap(64)
	n := 0
	cpu0, err := procCPUTime(cmd.Process.Pid)
	if err != nil {
		return out, err
	}
	vals, err := collectReadings(c, cmd.Process.Pid, 2, 10*time.Second,
		func(v any) bool { _, ok := v.(collector.CPUProfile); return ok },
		func() {
			_, _ = io.WriteString(stdin, "g")
			if err := expect("done"); err != nil {
				fmt.Fprintln(os.Stderr, err)
			}
		})
	if err != nil {
		return out, err
	}
	cpu1, err := procCPUTime(cmd.Process.Pid)
	if err != nil {
		return out, err
	}
	out.cpu = cpu1 - cpu0
	var hzMs, ms float64
	best := map[string]uint64{}
	for _, v := range vals {
		p, ok := v.(collector.CPUProfile)
		if !ok {
			continue
		}
		n++
		hzMs += p.SampleRateHz * float64(p.WindowMs)
		ms += float64(p.WindowMs)
		out.total += p.TotalSamples
		out.unresolved += p.UnresolvedSamples
		out.states.Symbolized += p.LeafStates.Symbolized
		out.states.FunctionOnly += p.LeafStates.FunctionOnly
		out.states.ModuleOffset += p.LeafStates.ModuleOffset
		out.states.Unresolved += p.LeafStates.Unresolved
		out.ends.Complete += p.StackEnds.Complete
		out.ends.Depth += p.StackEnds.Depth
		out.ends.Copy += p.StackEnds.Copy
		out.ends.Lost += p.StackEnds.Lost
		out.ends.NotCaptured += p.StackEnds.NotCaptured
		out.ends.FramePointers += p.StackEnds.FramePointers
		for _, s := range p.Sites {
			key, into := s.Func, out.sites
			if key == "" {
				key, into = s.Module, out.byModule
			}
			if s.Samples > best[key] {
				best[key] = s.Samples
				into[key] = s
			}
		}
	}
	if n == 0 {
		return out, fmt.Errorf("no CPU profile published")
	}
	if ms > 0 {
		out.hz = hzMs / ms
	}
	return out, nil
}

// procCPUTime is a process's utime+stime, its exited threads' included.
func procCPUTime(pid int) (time.Duration, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 13 {
		return 0, fmt.Errorf("/proc/%d/stat: %d fields", pid, len(f))
	}
	u, err1 := strconv.ParseUint(f[11], 10, 64)
	st, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("/proc/%d/stat: utime %v, stime %v", pid, err1, err2)
	}
	return time.Duration(u+st) * 10 * time.Millisecond, nil // USER_HZ is 100
}

// through is the busiest site whose stack holds fn.
func (r unwindRun) through(fn string) (collector.CPUSite, bool) {
	var best collector.CPUSite
	found := false
	for _, m := range []map[string]collector.CPUSite{r.sites, r.byModule} {
		for _, s := range m {
			if slices.Contains(frameFuncs(s.Stack), fn) && (!found || s.Samples > best.Samples) {
				best, found = s, true
			}
		}
	}
	return best, found
}

func frameFuncs(fs []symbol.Frame) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.Func
		if out[i] == "" {
			out[i] = fmt.Sprintf("%s+%#x", f.Module, f.Offset)
		}
	}
	return out
}

func hasPrefix(fs, want []string) bool {
	return len(fs) >= len(want) && slices.Equal(fs[:len(want)], want)
}

func siteNames(r unwindRun) string {
	var names []string
	for k := range r.sites {
		names = append(names, k)
	}
	for k := range r.byModule {
		names = append(names, "["+k+"]")
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func fileBuildID(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	m, err := symbol.OpenModule(f, path)
	if err != nil {
		return "", err
	}
	return m.BuildID(), nil
}
