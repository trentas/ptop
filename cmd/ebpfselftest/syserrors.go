//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── errors: failed syscalls by syscall, errno and target class (#242) ──────

//go:embed testdata/syserrors.c
var sysErrorsSource []byte

// What syserrors.c plants. Each value reaches it as a -D define. Every count
// is distinct, so a failure credited to the wrong key reads as a wrong number.
const (
	plantENOENT         = 7  // openat a missing file outside every class: other
	plantENOENTSystem   = 10 // … under /usr/lib: system
	plantENOENTVolume   = 11 // … in a kubelet volume mounted at /dev/shm: volume
	plantENOENTRelative = 12 // … by a relative path: unclassified
	plantRefused        = 5  // connect to a closed port
	plantEMFILE         = 9  // openat past RLIMIT_NOFILE
	plantENOSPC         = 6  // write to a full tmpfs
	plantClone          = 4  // clone at pids.max
	plantEagainNonblock = 8  // read a non-blocking empty socket
	plantEagainTimeout  = 3  // read a blocking socket past SO_RCVTIMEO
	plantEINTR          = 5  // read interrupted, no SA_RESTART
	plantRerun          = 6  // read interrupted and re-run: no failure
)

func sysErrorsDefines() []string {
	d := map[string]int{
		"N_ENOENT": plantENOENT, "N_ENOENT_SYSTEM": plantENOENTSystem,
		"N_ENOENT_VOLUME": plantENOENTVolume, "N_ENOENT_RELATIVE": plantENOENTRelative,
		"N_REFUSED": plantRefused, "N_EMFILE": plantEMFILE,
		"N_ENOSPC": plantENOSPC, "N_CLONE": plantClone,
		"N_EAGAIN_NONBLOCK": plantEagainNonblock, "N_EAGAIN_TIMEOUT": plantEagainTimeout,
		"N_EINTR": plantEINTR, "N_RERUN": plantRerun,
	}
	out := make([]string, 0, len(d))
	for k, v := range d {
		out = append(out, fmt.Sprintf("-D%s=%d", k, v))
	}
	sort.Strings(out)
	return out
}

// plantedError is one key the program plants, and what ptop must say of it.
type plantedError struct {
	syscall, errno, family, class string
	nonblock                      bool
	verdict                       collector.ErrorExpectation
	count                         uint64
}

func (p plantedError) key() string {
	return fmt.Sprintf("%s %s %s nonblock=%v", p.syscall, p.errno, p.class, p.nonblock)
}

func failureKey(syscall string, f collector.SyscallFailure) string {
	return fmt.Sprintf("%s %s %s nonblock=%v", syscall, f.ErrnoName, f.Class, f.Nonblock)
}

func plantedErrors(clone bool) []plantedError {
	p := []plantedError{
		{"openat", "ENOENT", "path", "other", false, collector.ErrorUndetermined, plantENOENT},
		{"openat", "ENOENT", "path", "system", false, collector.ErrorExpected, plantENOENTSystem},
		{"openat", "ENOENT", "path", "volume", false, collector.ErrorUnexpected, plantENOENTVolume},
		{"openat", "ENOENT", "path", "unclassified", false, collector.ErrorUndetermined, plantENOENTRelative},
		{"connect", "ECONNREFUSED", "fd", "socket", false, collector.ErrorUnexpected, plantRefused},
		{"openat", "EMFILE", "path", "system", false, collector.ErrorUnexpected, plantEMFILE}, // /dev/null
		{"write", "ENOSPC", "fd", "file", false, collector.ErrorUnexpected, plantENOSPC},
		{"read", "EAGAIN", "fd", "socket", true, collector.ErrorExpected, plantEagainNonblock},
		{"read", "EAGAIN", "fd", "socket", false, collector.ErrorUnexpected, plantEagainTimeout},
		{"read", "EINTR", "fd", "pipe", false, collector.ErrorExpected, plantEINTR},
	}
	if clone {
		p = append(p, plantedError{"clone", "EAGAIN", "process", "process", false, collector.ErrorUnexpected, plantClone})
	}
	return p
}

var verdictNames = map[collector.ErrorExpectation]string{
	collector.ErrorUndetermined: "undetermined",
	collector.ErrorUnexpected:   "unexpected",
	collector.ErrorExpected:     "expected",
}

// errorsReading is the collector's last snapshot once the program had planted.
type errorsReading struct {
	keys    map[string]collector.SyscallFailure // failureKey → failure
	perCall map[string]uint64                   // syscall → Errors
	keyed   uint64                              // every key's count
	unkeyed uint64
}

func readErrors(stats []collector.SyscallEvent) errorsReading {
	r := errorsReading{keys: map[string]collector.SyscallFailure{}, perCall: map[string]uint64{}}
	for _, s := range stats {
		if s.Errors > 0 {
			r.perCall[s.Name] = s.Errors
		}
		r.unkeyed += s.UnkeyedErrors
		for _, f := range s.Failures {
			r.keys[failureKey(s.Name, f)] = f
			r.keyed += f.Count
		}
	}
	return r
}

func (r errorsReading) perCallTotal() (sum uint64) {
	for _, n := range r.perCall {
		sum += n
	}
	return sum
}

// runSysErrors runs the program once under a syscalls collector and returns
// its last reading. short says no reading held every failure planted within
// the wait: the reading is still graded, so a miss is printed with its size.
func runSysErrors(bin, fill, volume string, cgroup *os.File, want uint64) (r errorsReading, short bool, err error) {
	mode := "noclone"
	if cgroup != nil {
		mode = "clone"
	}
	cmd := exec.Command(bin, fill, mode, volume)
	if cgroup != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroup.Fd())}
	}
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return errorsReading{}, false, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errorsReading{}, false, err
	}
	if err := cmd.Start(); err != nil {
		return errorsReading{}, false, err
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
		case <-time.After(10 * time.Second):
			return fmt.Errorf("the program did not say %q within 10s", want)
		}
	}
	if err := line("ready"); err != nil {
		return errorsReading{}, false, err
	}

	c := collector.NewSyscallsEBPFCollector()
	gat, err := startGather(c, cmd.Process.Pid)
	if err != nil {
		return errorsReading{}, false, err
	}
	if _, err := stdin.Write([]byte("g")); err != nil {
		gat.stop()
		return errorsReading{}, false, err
	}
	if err := line("done"); err != nil {
		gat.stop()
		return errorsReading{}, false, err
	}
	// The kernel counts at the call's exit, and the collector reads every
	// 500ms: wait for a reading that holds every planted failure.
	ok := gat.waitFor(3*time.Second, func(v any) bool {
		s, isStats := v.([]collector.SyscallEvent)
		return isStats && readErrors(s).perCallTotal() >= want
	})
	vals := gat.stop()
	for _, v := range vals {
		if s, isStats := v.([]collector.SyscallEvent); isStats {
			r = readErrors(s)
		}
	}
	return r, !ok, nil
}

// pidsCgroup makes a cgroup whose pids.max holds one task, so the program's
// clone fails with EAGAIN. why is set when the host cannot give one.
func pidsCgroup() (dir *os.File, cleanup func(), why string, err error) {
	cleanup = func() {}
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "pids") {
		return nil, cleanup, "the pids controller is not handed to /sys/fs/cgroup's children", nil
	}
	path := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-errors-%d", os.Getpid())
	if err := os.Mkdir(path, 0o755); err != nil {
		return nil, cleanup, "", err
	}
	remove := func() { _ = os.Remove(path) }
	if err := os.WriteFile(filepath.Join(path, "pids.max"), []byte("1"), 0); err != nil {
		remove()
		return nil, cleanup, "", err
	}
	if dir, err = os.Open(path); err != nil {
		remove()
		return nil, cleanup, "", err
	}
	return dir, func() { _ = dir.Close(); remove() }, "", nil
}

// checkSyscallErrors grades the failed calls a C program plants: each key's
// count, family, class and verdict, a path's class among them (system, a
// kubelet volume under a system directory, other, relative); that nothing
// else failed; that a call the
// kernel re-ran is one call with no failure, and one that returned EINTR is
// one failure; that the totals agree; and, with the kernel's key table shrunk
// to 3, that what overflows it is still counted.
func checkSyscallErrors(g *grader, pid int) {
	_ = pid // the target is the planted program, not this process
	dir, err := os.MkdirTemp("", "ptop-selftest-errors-")
	if err != nil {
		g.broken("errors", "make a work directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "syserrors", sysErrorsSource, append([]string{"-O1", "-fno-builtin"}, sysErrorsDefines()...))
	if err != nil {
		g.broken("errors", "build the planted program", err)
		return
	}
	fill := filepath.Join(dir, "tmpfs")
	if err := os.Mkdir(fill, 0o755); err != nil {
		g.broken("errors", "make the tmpfs mount point", err)
		return
	}
	if err := unix.Mount("tmpfs", fill, "tmpfs", 0, "size=64k"); err != nil {
		g.broken("errors", "mount a 64 KiB tmpfs", err)
		return
	}
	defer unix.Unmount(fill, unix.MNT_DETACH)
	// A kubelet volume, laid out as the kubelet does under a scratch root:
	// the program binds it at /dev/shm in a mount namespace of its own.
	volume := filepath.Join(dir, "kubelet", "pods", configPodUID, "volumes", "kubernetes.io~empty-dir", "scratch")
	if err := os.MkdirAll(volume, 0o755); err != nil {
		g.broken("errors", "the kubelet's layout", err)
		return
	}

	cg, cleanup, why, err := pidsCgroup()
	if err != nil {
		g.broken("errors", "a cgroup at pids.max 1", err)
		return
	}
	defer cleanup()
	if why != "" {
		g.skip("errors", "clone at pids.max fails with EAGAIN, class process, unexpected", why)
	}
	planted := plantedErrors(cg != nil)
	var total uint64
	for _, p := range planted {
		total += p.count
	}

	r, short, err := runSysErrors(bin, fill, volume, cg, total)
	if err != nil {
		g.broken("errors", "plant and read", err)
		return
	}
	if short {
		g.note("errors", "no reading held the %d failures planted within 3s: grading the last", total)
	}
	got := r.keys
	for _, p := range planted {
		e := got[p.key()]
		g.check("errors", p.key(), e.Count == p.count && e.Family == p.family && e.Verdict == p.verdict,
			fmt.Sprintf("%d, %s, %s", p.count, p.family, verdictNames[p.verdict]),
			fmt.Sprintf("%d, %s, %s", e.Count, orNone(e.Family), verdictNames[e.Verdict]))
		delete(got, p.key())
	}
	var extra, kernelCodes []string
	for k, e := range got {
		extra = append(extra, fmt.Sprintf("%s ×%d", k, e.Count))
		if e.Errno >= 512 && e.Errno <= 530 {
			kernelCodes = append(kernelCodes, k)
		}
	}
	sort.Strings(extra)
	g.check("errors", "no failure the program did not plant (the re-run reads included)", len(extra) == 0,
		"none", orNone(strings.Join(extra, "; ")))
	g.check("errors", "no in-kernel restart code", len(kernelCodes) == 0, "none", orNone(strings.Join(kernelCodes, "; ")))

	perCall := map[string]uint64{}
	for _, p := range planted {
		perCall[p.syscall] += p.count
	}
	g.check("errors", "each syscall's failures", fmt.Sprint(sortedCounts(r.perCall)) == fmt.Sprint(sortedCounts(perCall)),
		sortedCounts(perCall), sortedCounts(r.perCall))
	g.check("errors", "keyed + unkeyed = every failure", r.keyed+r.unkeyed == r.perCallTotal() && r.perCallTotal() == total,
		fmt.Sprintf("%d", total), fmt.Sprintf("%d keyed + %d unkeyed, %d by syscall", r.keyed, r.unkeyed, r.perCallTotal()))

	// The kernel's key table full: what it has no room for is counted unkeyed.
	restore := bpf.SyscallErrorKeysForSelftest(3)
	r, short, err = runSysErrors(bin, fill, volume, cg, total)
	restore()
	if err != nil {
		g.broken("errors", "plant and read with 3 keys", err)
		return
	}
	if short {
		g.note("errors", "3 keys: no reading held the %d failures planted within 3s: grading the last", total)
	}
	g.check("errors", "3 keys: the table holds 3 and counts the rest unkeyed, by syscall",
		len(r.keys) == 3 && r.unkeyed > 0 && r.keyed+r.unkeyed == total && r.perCallTotal() == total,
		fmt.Sprintf("3 keys, keyed + unkeyed = %d", total),
		fmt.Sprintf("%d keys, %d keyed + %d unkeyed, %d by syscall", len(r.keys), r.keyed, r.unkeyed, r.perCallTotal()))
}

func sortedCounts(m map[string]uint64) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}
