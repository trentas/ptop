//go:build linux && ebpf

package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/noderunq.c
var nodeRunqSource []byte

// ─── noderunq: how long a pod waits for a CPU, and who has it (#238) ───
//
// Pods that share a CPU, each of which knows how long it waited: the clock's time less its
// threads' own. The machine's other work is on that CPU too, and is nobody's of these.

type runqProgram struct {
	pod nodePod
	cmd *exec.Cmd
	out *bytes.Buffer
}

// waited is what its threads say, once it is over.
func (p *runqProgram) waited() (time.Duration, error) {
	if err := p.cmd.Wait(); err != nil {
		return 0, fmt.Errorf("%w: %s", err, p.out)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(p.out.String()), 10, 64)
	return time.Duration(n), err
}

func checkNodeRunq(g *grader, _ int) {
	const axis = "noderunq"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "the waits for a CPU", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-noderunq-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "noderunq", nodeRunqSource, []string{"-O1", "-pthread"})
	if err != nil {
		broken("build noderunq.c", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-noderunq-%d", os.Getpid())
	defer removeCgroups(base)
	made := 0
	pod := func() (nodePod, error) {
		made++
		p := nodePod{base: base, uid: fmt.Sprintf("%08x-0238-4b10-8c4e-%012x", os.Getpid(), made), cid: strings.Repeat(fmt.Sprintf("0238%04x", made), 8)}
		return p, p.mkdir()
	}
	start := func(p nodePod, args ...string) (*runqProgram, error) {
		cg, err := os.Open(p.dir())
		if err != nil {
			return nil, err
		}
		defer cg.Close()
		r := &runqProgram{pod: p, cmd: exec.Command(bin, args...), out: &bytes.Buffer{}}
		r.cmd.Stdout = r.out
		r.cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		return r, r.cmd.Start()
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Interference: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer func() { _ = rec.Close() }()
	read := func(from time.Time, p nodePod) (*pb.ReadInterferenceResponse, *pb.NodeRunQueue) {
		res := rec.ReadInterference(&pb.ReadInterferenceRequest{From: timestamppb.New(from), PodUids: []string{p.uid}})
		if len(res.RunQueues) == 0 {
			return res, &pb.NodeRunQueue{}
		}
		return res, res.RunQueues[0]
	}
	if res, _ := read(time.Now(), nodePod{uid: "none"}); res.NotWatched != 0 {
		broken("watch the waits", fmt.Errorf("%s", res.NotWatchedDetail))
		return
	}
	by := func(q *pb.NodeRunQueue, uid string) (ns uint64) {
		for _, o := range q.Occupants {
			if o.Owner.PodUid == uid {
				ns += o.Ns
			}
		}
		return ns
	}
	parts := func(q *pb.NodeRunQueue) uint64 {
		sum := q.QuotaNs + q.OwnNs + q.UnattributedNs + q.OtherOccupantsNs
		for _, o := range q.Occupants {
			sum += o.Ns
		}
		return sum
	}
	line := func(q *pb.NodeRunQueue, hog string) string {
		ms := func(n uint64) string { return fmt.Sprintf("%.1f", float64(n)/1e6) }
		return fmt.Sprintf("%s ms in %d waits, %s of them long: the hog %s, its quota %s, its own %s, not known %s",
			ms(q.WaitNs), q.Waits, ms(q.LongWaitNs), ms(by(q, hog)), ms(q.QuotaNs), ms(q.OwnNs), ms(q.UnattributedNs))
	}
	near := func(got, want uint64, share, slack float64) bool {
		d := float64(got) - float64(want)
		return d <= float64(want)*share+slack && -d <= float64(want)*share+slack
	}
	cpu := strconv.Itoa(runtime.NumCPU() - 1)
	const run = "1500"

	// ── a hog ──
	victim, err1 := pod()
	hog, err2 := pod()
	idle, err3 := pod()
	if err := firstErr(err1, err2, err3); err != nil {
		broken("the pods", err)
		return
	}
	defer victim.rmdir()
	defer hog.rmdir()
	defer idle.rmdir()
	from := time.Now()
	v, err1 := start(victim, "spin", cpu, run, "1")
	h, err2 := start(hog, "spin", cpu, run, "1")
	i, err3 := start(idle, "nap", run, "1", "200")
	if err := firstErr(err1, err2, err3); err != nil {
		broken("a victim and a hog", err)
		return
	}
	want, err1 := v.waited()
	_, err2 = h.waited()
	napped, err3 := i.waited()
	if err := firstErr(err1, err2, err3); err != nil {
		broken("a victim and a hog", err)
		return
	}
	res, q := read(from, victim)
	g.check(axis, "a victim beside a hog: it waited as long as it says", near(q.WaitNs, uint64(want), 0.03, 3e6),
		fmt.Sprintf("%.1fms, within 3%%", float64(want)/1e6), line(q, hog.uid))
	g.check(axis, "  the long waits are the hog's", q.LongWaitNs > uint64(want)/2 && by(q, hog.uid) >= q.LongWaitNs*90/100 && q.QuotaNs == 0,
		"90% or more, and no quota", line(q, hog.uid))
	g.check(axis, "  the parts of the long waits are the whole", parts(q) == q.LongWaitNs && res.OccupantsWhole, fmt.Sprint(q.LongWaitNs), fmt.Sprint(parts(q), " ", res.OccupantsWhole))
	var hist uint64
	for _, n := range q.Histogram {
		hist += n
	}
	g.check(axis, "  the histogram has every wait", hist == q.Waits && hist > 0, fmt.Sprint(q.Waits), fmt.Sprint(hist))
	_, q = read(from, idle)
	g.check(axis, "  a pod that naps beside them has no nap for a wait", near(q.WaitNs, uint64(napped), 0.03, 5e6),
		fmt.Sprintf("%.1fms, within 5", float64(napped)/1e6), line(q, hog.uid))

	// ── its own threads ──
	own, err := pod()
	if err != nil {
		broken("a pod", err)
		return
	}
	defer own.rmdir()
	from = time.Now()
	o, err := start(own, "spin", cpu, run, "3")
	if err == nil {
		want, err = o.waited()
	}
	if err != nil {
		broken("three threads on a CPU", err)
		return
	}
	_, q = read(from, own)
	g.check(axis, "three threads of a pod on a CPU: they wait for each other", near(q.WaitNs, uint64(want), 0.03, 3e6) && q.OwnNs >= q.LongWaitNs*90/100,
		fmt.Sprintf("%.1fms, 90%% of the long ones its own", float64(want)/1e6), line(q, ""))

	// ── its own quota, beside the same hog ──
	held, err := pod()
	if err != nil {
		broken("a pod", err)
		return
	}
	defer held.rmdir()
	above := filepath.Dir(held.dir()) // the pod's, as the kubelet limits one: the container has a queue below it
	why := cpuQuota(above, "20000 100000")
	if why == "" {
		if err := os.WriteFile(filepath.Join(above, "cgroup.subtree_control"), []byte("+cpu"), 0o644); err != nil {
			why = err.Error()
		}
	}
	switch {
	case why != "":
		g.skip(axis, "a CPU quota", why)
	default:
		from = time.Now()
		v, err1 := start(held, "spin", cpu, run, "1")
		h, err2 := start(hog, "spin", cpu, run, "1")
		if err := firstErr(err1, err2); err != nil {
			broken("a pod with a quota", err)
			return
		}
		want, err1 = v.waited()
		_, err2 = h.waited()
		throttled, err3 := throttledTime(above)
		if err := firstErr(err1, err2, err3); err != nil {
			broken("a pod with a quota", err)
			return
		}
		res, q := read(from, held)
		g.check(axis, "a pod held by its own quota beside the hog: that time is the quota's, by the kernel's own count",
			res.QuotaNotTold == "" && throttled > 500*time.Millisecond && near(q.QuotaNs, uint64(throttled), 0.03, 3e6),
			fmt.Sprintf("%.1fms, within 3%%", float64(throttled)/1e6), line(q, hog.uid)+" "+res.QuotaNotTold)
		g.check(axis, "  and only the rest is the hog's", by(q, hog.uid) <= q.LongWaitNs-q.QuotaNs && near(q.WaitNs, uint64(want), 0.03, 3e6),
			fmt.Sprintf("%.1fms in all", float64(want)/1e6), line(q, hog.uid))
	}

	// ── more switches in a wait than are looked back over ──
	last, err1 := pod()
	busy, err2 := pod()
	if err := firstErr(err1, err2); err != nil {
		broken("the pods", err)
		return
	}
	defer last.rmdir()
	defer busy.rmdir()
	from = time.Now()
	w, err1 := start(last, "spin", cpu, "600", "1")
	b, err2 := start(busy, "pass", cpu, "500", "3")
	if err := firstErr(err1, err2); err != nil {
		broken("a wait of many switches", err)
		return
	}
	_, err1 = w.waited()
	_, err2 = b.waited()
	if err := firstErr(err1, err2); err != nil {
		broken("a wait of many switches", err)
		return
	}
	_, q = read(from, last)
	g.check(axis, "a wait with more switches in it than are looked back over: the rest is not known, and is told",
		q.LongWaitNs > 100e6 && parts(q) == q.LongWaitNs && q.UnattributedNs > q.LongWaitNs/2 && by(q, busy.uid) > 0,
		"most of the long waits, and the parts are the whole", fmt.Sprintf("%s; the parts are %.1f", line(q, busy.uid), float64(parts(q))/1e6))

	// ── sleepers that the kernel moves, on a machine with no CPU to spare ──
	sleepers, err1 := pod()
	load, err2 := pod()
	if err := firstErr(err1, err2); err != nil {
		broken("the pods", err)
		return
	}
	defer sleepers.rmdir()
	defer load.rmdir()
	from = time.Now()
	n := runtime.NumCPU()
	s, err1 := start(sleepers, "nap", "3000", strconv.Itoa(min(4*n, 256)), "150")
	l, err2 := start(load, "nap", "3000", strconv.Itoa(min(6*n, 256)), "3")
	if err := firstErr(err1, err2); err != nil {
		broken("threads that sleep on a busy machine", err)
		return
	}
	want, err1 = s.waited()
	_, err2 = l.waited()
	if err := firstErr(err1, err2); err != nil {
		broken("threads that sleep on a busy machine", err)
		return
	}
	res, q = read(from, sleepers)
	g.check(axis, "threads that sleep and are moved: no sleep passes for a wait", q.WaitNs <= uint64(want)*103/100+10e6 && q.WaitNs >= uint64(want)*60/100,
		fmt.Sprintf("%.1fms at most, and 60%% of it or more", float64(want)/1e6), fmt.Sprintf("%s; %d waits left out", line(q, load.uid), res.Losses.GetAsleepWaits()))

	// ── the budget ──
	_ = rec.Close()
	rec, err = node.Start(node.Options{Budget: node.Budget{MaxCPUPct: 0.05, Every: 100 * time.Millisecond, Cooldown: time.Minute}, Watch: bpf.NodeOptions{Interference: true}})
	if err != nil {
		broken("a recorder with a small budget", err)
		return
	}
	l, err = start(load, "nap", "8000", strconv.Itoa(min(6*n, 256)), "1")
	if err != nil {
		broken("a storm of switches", err)
		return
	}
	defer func() { _ = l.cmd.Process.Kill(); _ = l.cmd.Wait() }()
	var got []string
	waitUntil(8*time.Second, func() bool {
		got = nil
		res, _ = read(from, load)
		for _, s := range res.Sheds {
			got = append(got, strings.TrimPrefix(s.Interference.String(), "NODE_INTERFERENCE_PART_"))
		}
		return len(got) == 2
	})
	g.check(axis, "over the budget, who ran goes first and then the waits, and it says so",
		strings.Join(got, " ") == "OCCUPANTS RUN_QUEUE" && res.NotWatched == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SHED && !res.OccupantsWhole,
		"OCCUPANTS RUN_QUEUE, not watched: SHED", fmt.Sprintf("%s, not watched: %v", strings.Join(got, " "), res.NotWatched))
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// cpuQuota limits a cgroup's CPU, or says why it cannot.
func cpuQuota(dir, max string) string {
	// The controller has to be given down the path first.
	rel, _ := filepath.Rel("/sys/fs/cgroup", filepath.Dir(dir))
	at := "/sys/fs/cgroup"
	for _, d := range append([]string{""}, strings.Split(rel, "/")...) {
		at = filepath.Join(at, d)
		if err := os.WriteFile(filepath.Join(at, "cgroup.subtree_control"), []byte("+cpu"), 0o644); err != nil {
			return err.Error()
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "cpu.max")); err != nil {
		return "the kernel has no CPU quota (CONFIG_CFS_BANDWIDTH)"
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(max), 0o644); err != nil {
		return err.Error()
	}
	return ""
}

func throttledTime(dir string) (time.Duration, error) {
	b, err := os.ReadFile(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return 0, err
	}
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, "throttled_usec "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return time.Duration(n) * time.Microsecond, err
		}
	}
	return 0, fmt.Errorf("cpu.stat has no throttled_usec")
}
