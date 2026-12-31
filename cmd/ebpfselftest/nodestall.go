//go:build linux && ebpf

package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/nodestall.c
var nodeStallSource []byte

// smallMachine is the most memory of a machine that the case runs out of it: a virtual one,
// and nobody's desk.
const smallMachine = 4 << 30

// ─── nodestall: the memory a pod has to free first, and the softirqs on top of it (#238) ───
//
// The kernel counts each by itself: memory.events has every time a cgroup met its limit, and
// allocstall every time a thread of the machine had to free memory. PSI has the time.

func checkNodeStall(g *grader, _ int) {
	const axis = "nodestall"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "what holds a pod up", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodestall-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodestall", nodeStallSource, []string{"-O1"})
	if err != nil {
		broken("build nodestall.c", err)
		return
	}
	file, done, err := diskFile(36 << 20)
	if err != nil {
		broken("a file to read", err)
		return
	}
	defer done()
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodestall-%d", os.Getpid())
	defer removeCgroups(base)
	made := 0
	pod := func() nodePod {
		made++
		p := nodePod{base: base, uid: fmt.Sprintf("%08x-0238-4b11-8c4e-%012x", os.Getpid(), made), cid: strings.Repeat(fmt.Sprintf("0239%04x", made), 8)}
		if err == nil {
			err = p.mkdir()
		}
		return p
	}
	start := func(p nodePod, args ...string) (*exec.Cmd, *bytes.Buffer, error) {
		cg, err := os.Open(p.dir())
		if err != nil {
			return nil, nil, err
		}
		defer cg.Close()
		out := &bytes.Buffer{}
		cmd := exec.Command(bin, args...)
		cmd.Stdout = out
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		return cmd, out, cmd.Start()
	}
	run := func(p nodePod, args ...string) error {
		cmd, _, err := start(p, args...)
		if err != nil {
			return err
		}
		return cmd.Wait()
	}
	limited, free, hog, short, victim, sender := pod(), pod(), pod(), pod(), pod(), pod()
	if err != nil {
		broken("the pods", err)
		return
	}
	for _, p := range []nodePod{limited, free, hog, short, victim, sender} {
		defer p.rmdir()
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Interference: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer func() { _ = rec.Close() }()
	read := func(from time.Time, p nodePod) (*pb.ReadInterferenceResponse, *pb.NodeHeld) {
		res := rec.ReadInterference(&pb.ReadInterferenceRequest{From: timestamppb.New(from), PodUids: []string{p.uid}})
		if len(res.Held) == 0 {
			return res, &pb.NodeHeld{}
		}
		return res, res.Held[0]
	}
	res, _ := read(time.Now(), free)
	if res.ReclaimNotTold != "" || res.SoftirqNotTold != "" || res.Machine == nil || res.Machine.StealNs == nil || res.Machine.KswapdWakes == nil {
		broken("watch the stalls", fmt.Errorf("reclaim %q, softirq %q, machine %v", res.ReclaimNotTold, res.SoftirqNotTold, res.Machine))
		return
	}

	// ── a cgroup at its own limit ──
	if why := memoryLimit(limited.dir(), 16<<20); why != "" {
		g.skip(axis, "a memory limit", why)
	} else {
		from := time.Now()
		if err := firstErr(run(limited, "read", "0", file, "8", "0"), run(free, "read", "0", file, "8", "0")); err != nil {
			broken("read a file", err)
			return
		}
		met, err := counterIn(filepath.Join(limited.dir(), "memory.events"), "max ")
		if err != nil {
			broken("the kernel's count", err)
			return
		}
		_, h := read(from, limited)
		// The kernel counts one that may not wait, and fails, as well.
		m := h.Reclaim.GetMemcg()
		g.check(axis, "a pod at its own memory limit: a stall for each time the kernel says it met it",
			met > 20 && m.GetStalls() <= uint64(met) && m.GetStalls() >= uint64(met)*98/100 && h.Reclaim.GetGlobal().GetStalls() == 0, fmt.Sprintf("%d of its limit, or 2%% less, none of the machine", met), fmt.Sprint(h.Reclaim))
		if psi, ok := pressureNs(limited.dir(), "memory", "some"); !ok {
			g.skip(axis, "  the stalls' time", "the kernel keeps no memory.pressure")
		} else {
			// PSI has the waits for a page that was thrown out too soon as well. Its total is an
			// average over the CPUs a cgroup ran on, and this one ran on one.
			g.check(axis, "  their time is in the kernel's own account of it", m.GetNs() > 0 && m.GetNs() <= psi+psi/20+100e3 && h.Pressure.GetMemory().GetSome() != nil,
				fmt.Sprintf("%.2fms at most", float64(psi)/1e6), fmt.Sprintf("%.2fms", float64(m.GetNs())/1e6))
		}
		_, h = read(from, free)
		g.check(axis, "  a pod with no limit that reads the same has none", h.Reclaim.GetMemcg() == nil, "none", fmt.Sprint(h.Reclaim))
	}

	// ── softirqs of somebody else's packets ──
	if n := runtime.NumCPU(); n < 2 {
		g.skip(axis, "softirqs on another CPU", "the machine has one")
	} else {
		from := time.Now()
		v, _, err1 := start(victim, "spin", strconv.Itoa(n-1), "1500")
		s, _, err2 := start(sender, "flood", strconv.Itoa(n-2), strconv.Itoa(n-1), "1500")
		if err := firstErr(err1, err2); err != nil {
			broken("a flood of packets", err)
			return
		}
		err1, err2 = v.Wait(), s.Wait()
		var exit *exec.ExitError
		switch {
		case errors.As(err2, &exit) && exit.ExitCode() == 90:
			g.skip(axis, "a flood of packets", "the kernel cannot give their receiving to another CPU (CONFIG_RPS)")
		case firstErr(err1, err2) != nil:
			broken("a flood of packets", firstErr(err1, err2))
			return
		default:
			res, h := read(from, victim)
			_, own := read(from, sender)
			rx, theirs := softirqNs(h, "NET_RX"), softirqNs(own, "NET_RX")
			detail := fmt.Sprintf("the victim's %.1fms, the sender's %.1f, ksoftirqd's %v", float64(rx)/1e6, float64(theirs)/1e6, res.Machine.SoftirqsThread)
			g.check(axis, "a pod that sends nothing, on the CPU that receives another's flood: the time is taken from it",
				rx > 20e6 && rx < 1600e6, "20ms or more of NET_RX", detail)
			g.check(axis, "  what ran on an idle CPU, and in ksoftirqd, is nobody's", len(res.Machine.SoftirqsIdle) > 0 && len(res.Machine.SoftirqsThread) > 0,
				"some of each", fmt.Sprintf("idle %v, ksoftirqd %v", res.Machine.SoftirqsIdle, res.Machine.SoftirqsThread))
			psi, ok := pressureNs(victim.dir(), "irq", "full")
			if !ok || psi == 0 {
				g.skip(axis, "  its time", "the kernel keeps no irq.pressure")
			} else {
				all := uint64(0)
				for _, s := range h.Softirqs {
					all += s.Ns
				}
				// PSI has the hard interrupts too.
				g.check(axis, "  its time is the kernel's own account of it", all <= psi+psi/20 && all >= psi/2,
					fmt.Sprintf("%.1fms at most, and half of it or more", float64(psi)/1e6), fmt.Sprintf("%.1fms", float64(all)/1e6))
			}
		}
	}

	// ── a machine with no memory ──
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil {
		broken("the machine's memory", err)
		return
	}
	if total := uint64(info.Totalram) * uint64(info.Unit); total > smallMachine {
		g.skip(axis, "a machine short of memory", fmt.Sprintf("it has %d GiB, and the case fills one of %d at most", total>>30, smallMachine>>30))
		return
	}
	from := time.Now()
	before, err1 := allocStalls()
	h, held, err2 := start(hog, "hold", "64", "60000")
	if err := firstErr(err1, err2); err != nil {
		broken("a hog of memory", err)
		return
	}
	defer func() { _ = h.Process.Kill(); _ = h.Wait() }()
	if !waitUntil(20*time.Second, func() bool { return held.Len() > 0 }) {
		broken("a hog of memory", errors.New("it does not have it all after 20s"))
		return
	}
	var all []*exec.Cmd
	for cpu, n := 0, runtime.NumCPU(); cpu < n; cpu++ {
		one, _, err := start(short, "read", strconv.Itoa(cpu), file, "20", strconv.Itoa(max(48/n, 4)))
		if err != nil {
			broken("read a file with no memory left", err)
			return
		}
		all = append(all, one)
	}
	for _, one := range all {
		err = errors.Join(err, one.Wait())
	}
	if err != nil {
		broken("read a file with no memory left", err)
		return
	}
	after, err := allocStalls()
	if err != nil {
		broken("the kernel's count", err)
		return
	}
	res = rec.ReadInterference(&pb.ReadInterferenceRequest{From: timestamppb.New(from), Top: 200})
	sum, its := uint64(0), &pb.NodeHeld{}
	for _, one := range res.Held {
		sum += one.Reclaim.GetGlobal().GetStalls()
		if one.Owner.PodUid == short.uid {
			its = one
		}
	}
	want := uint64(after - before)
	// The kernel counts one again when it starts over in it.
	g.check(axis, "a machine that a neighbour filled: the stalls are those the kernel counts, and are the machine's",
		sum > 5 && sum <= want && sum >= want/2, fmt.Sprintf("%d at most, and half of them or more", want), fmt.Sprint(sum))
	g.check(axis, "  the victim's are of the machine, and none of a limit", its.Reclaim.GetGlobal().GetNs() > 0 && its.Reclaim.GetMemcg() == nil && res.Machine.GetKswapdWakes() > 0,
		"global alone, and kswapd awake", fmt.Sprintf("%v, %d wakes", its.Reclaim, res.Machine.GetKswapdWakes()))
}

// diskFile is a file whose pages the kernel can free, unlike a tmpfs's: one of holes, that
// nobody has read. Where no disk can be written it is this program's own, of which the pages
// that are mapped stay another cgroup's.
func diskFile(size int64) (path string, done func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	for _, dir := range []string{os.TempDir(), "/var/tmp", filepath.Dir(exe)} {
		var fs syscall.Statfs_t
		if syscall.Statfs(dir, &fs) != nil || fs.Type == unix.TMPFS_MAGIC || fs.Type == unix.RAMFS_MAGIC {
			continue
		}
		f, err := os.CreateTemp(dir, "ptop-selftest-nodestall-")
		if err != nil {
			continue
		}
		err = errors.Join(f.Truncate(size), f.Close())
		if err != nil {
			_ = os.Remove(f.Name())
			continue
		}
		return f.Name(), func() { _ = os.Remove(f.Name()) }, nil
	}
	return exe, func() {}, nil
}

func softirqNs(h *pb.NodeHeld, vector string) uint64 {
	for _, s := range h.Softirqs {
		if s.Vector == vector {
			return s.Ns
		}
	}
	return 0
}

// memoryLimit limits a cgroup's memory, or says why it cannot.
func memoryLimit(dir string, bytes int) string {
	if why := giveController(filepath.Dir(dir), "memory"); why != "" {
		return why
	}
	if _, err := os.Stat(filepath.Join(dir, "memory.max")); err != nil {
		return "the kernel has no memory controller"
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.Itoa(bytes)), 0o644); err != nil {
		return err.Error()
	}
	return ""
}

// giveController hands a controller down to the cgroups below dir.
func giveController(dir, name string) string {
	rel, _ := filepath.Rel("/sys/fs/cgroup", dir)
	at := "/sys/fs/cgroup"
	for _, d := range append([]string{""}, strings.Split(rel, "/")...) {
		at = filepath.Join(at, d)
		if err := os.WriteFile(filepath.Join(at, "cgroup.subtree_control"), []byte("+"+name), 0o644); err != nil {
			return err.Error()
		}
	}
	return ""
}

// counterIn adds up the numbers of the lines that begin so.
func counterIn(path, prefix string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	sum, found := 0, false
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, prefix) {
			f := strings.Fields(l)
			n, err := strconv.Atoi(f[len(f)-1])
			if err != nil {
				return 0, err
			}
			sum, found = sum+n, true
		}
	}
	if !found {
		return 0, fmt.Errorf("%s has no %q", path, prefix)
	}
	return sum, nil
}

func allocStalls() (int, error) { return counterIn("/proc/vmstat", "allocstall") }

// pressureNs is a cgroup's PSI total, once the kernel has brought it up to date: it does so
// every 2s at most.
func pressureNs(dir, resource, line string) (uint64, bool) {
	time.Sleep(2100 * time.Millisecond)
	b, err := os.ReadFile(filepath.Join(dir, resource+".pressure"))
	if err != nil {
		return 0, false
	}
	for l := range strings.Lines(string(b)) {
		if _, v, ok := strings.Cut(l, "total="); ok && strings.HasPrefix(l, line) {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n * 1000, err == nil
		}
	}
	return 0, false
}
