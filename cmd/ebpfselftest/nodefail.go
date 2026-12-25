//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// ─── nodefail: what failed, counted by workload (#234) ─────────────────────
//
// A pod plants each failure a distinct number of times, and a summary of the
// window has to give those numbers and no other. A second pod does nothing:
// its counts are zeros, and a zero is only given for a kind that was recorded
// all through the window. What is short of that has to say so instead.

// noBudget: the selftest is one process with the recorder, and what its plants
// cost is not the recorder's.
var noBudget = node.Budget{MaxCPUPct: 1e6, MaxMemoryBytes: 4 << 30}

const (
	nodeFailPeer = "nodefail:"
	nodeFailAddr = "127.0.0.32" // refuses, but for the port that resets

	failExits   = 3 // of code 7
	failTerms   = 2 // that send themselves a SIGTERM and die of it
	failCleans  = 4 // of code 0
	failRefused = 50
	failResets  = 5
	failLate    = 9 // resets of a connection the pod had closed
	failGiveUps = 6 // connects closed before an answer

	// failEvery is how long failures are counted together here. The case waits
	// for one to begin, so that its window cuts none.
	failEvery = time.Second
)

func checkNodeFail(g *grader, _ int) {
	const axis = "nodefail"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil || !hasField(string(ctrl), "memory") {
		g.skip(axis, "failures attributed to a pod by cgroup", "no cgroup v2 hierarchy whose children have the memory controller")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodefail-%d", os.Getpid())
	pod := nodePod{base: base, uid: "5d0c7a10-93b2-4c55-8f0e-21a6c4e0b7f3", cid: strings.Repeat("b7c6d5e4", 8), name: "api-0"}
	greedy := pod // the same pod's second container
	greedy.cid = strings.Repeat("9a8b7c6d", 8)
	quiet := nodePod{base: base, uid: "11112222-3333-4444-8555-666677778888", cid: strings.Repeat("01234567", 8), name: "quiet"}
	defer removeCgroups(base)
	defer quiet.rmdir()
	defer removeCgroups(greedy.dir(), pod.dir(), pod.slice())
	if err := failCgroups(base, pod, greedy, quiet); err != nil {
		broken("the pods' cgroups", err)
		return
	}
	logs, err := os.MkdirTemp("", "ptop-selftest-nodefail-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(logs)
	for _, p := range []nodePod{pod, quiet} {
		if err := os.Mkdir(filepath.Join(logs, "shop_"+p.name+"_"+p.uid), 0o755); err != nil {
			broken("the pods' log directories", err)
			return
		}
	}
	defer node.PodLogsForSelftest(logs)()
	resets, err := net.Listen("tcp4", nodeFailAddr+":0")
	if err != nil {
		broken("the peer that resets", err)
		return
	}
	defer resets.Close()
	go func() {
		for {
			c, err := resets.Accept()
			if err != nil {
				return
			}
			b := make([]byte, 4)
			if n, _ := c.Read(b); n > 1 {
				_, _ = c.Read(b) // the end: the pod has closed it
			}
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}
	}()
	full, stopFull, err := startServingPeer(backlogPeer)
	if err != nil {
		broken("the peer that does not answer", err)
		return
	}
	defer stopFull()

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true, Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()

	cg, err := os.Open(pod.dir())
	if err != nil {
		broken("the pod", err)
		return
	}
	defer cg.Close()
	cmd := peerCmd(fmt.Sprintf("%s%d,%d", nodeFailPeer, resets.Addr().(*net.TCPAddr).Port, full))
	cmd.SysProcAttr = pod.attrs(cg)
	in, err := cmd.StdinPipe()
	if err != nil {
		broken("the pod", err)
		return
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		broken("the pod", err)
		return
	}
	if err := cmd.Start(); err != nil {
		broken("the pod", err)
		return
	}
	run := &runningPod{cmd: cmd, in: in, out: bufio.NewReader(out)}
	defer run.stop()

	// Once first: what a process does the first time alone is not in the
	// window, and what is outside of it must not be counted.
	if err := run.plant(); err != nil {
		broken("the pod's events", err)
		return
	}
	nextInterval()
	from := time.Now()
	if _, err := fmt.Fprintln(in, "plant"); err != nil {
		broken("the pod's events", err)
		return
	}
	half, err := run.line()
	if err != nil {
		broken("the pod's events", err)
		return
	}
	victim, err := failOOM(greedy)
	if err != nil {
		broken("the OOM kill", err)
		return
	}
	entry := cmd.Process.Pid
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	to := time.Now()

	window := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to), PodUids: []string{pod.uid, quiet.uid},
		CgroupIds: []uint64{cgroupID(pod.dir())}}
	sum := func(req *pb.SummarizeRequest) *pb.SummarizeResponse {
		s, err := rec.Summarize(context.Background(), req)
		if err != nil {
			broken("a summary", err)
		}
		return s
	}
	s := sum(window)
	if s == nil {
		return
	}
	g.check(axis, "the summary has the workloads asked for, and no other",
		failNames(s) == "[api-0/b7c6 api-0/ quiet/]", "[api-0/b7c6 api-0/ quiet/]", failNames(s))
	if len(s.Workloads) != 3 {
		return
	}
	first, mine, zeros := s.Workloads[0], s.Workloads[1], s.Workloads[2]
	want := []struct {
		kind pb.NodeEventKind
		n    uint64
		rows string
	}{
		{pb.NodeEventKind_NODE_EVENT_KIND_EXIT, failExits + failTerms + 2,
			fmt.Sprintf("1×SIGKILL init, 1×SIGKILL oom, %d×SIGTERM, %d×code 7", failTerms, failExits)},
		{pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT, failCleans, fmt.Sprintf("%d×code 0", failCleans)},
		{pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL, failTerms + 2,
			fmt.Sprintf("1×SIGKILL kernel, 1×SIGKILL process HOST, %d×SIGTERM self", failTerms)},
		{pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL, 1, fmt.Sprintf("1×cgroup, a POD's, %d", oomLimit)},
		{pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE, failRefused + failGiveUps,
			fmt.Sprintf("%d×abandoned, %d×refused ECONNREFUSED", failGiveUps, failRefused)},
		{pb.NodeEventKind_NODE_EVENT_KIND_RESET, failResets, fmt.Sprintf("%d×reset ECONNRESET", failResets)},
		{pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR, 0, ""},
	}
	for _, w := range want {
		c := failCount(mine, w.kind)
		if w.kind == pb.NodeEventKind_NODE_EVENT_KIND_CLEAN_EXIT {
			// The second container's program is Go, which forks once on its own.
			c = failCount(first, w.kind)
		}
		name := strings.TrimPrefix(w.kind.String(), "NODE_EVENT_KIND_")
		rows := failRows(c)
		g.check(axis, "the pod's window: "+name, failIs(s, c, w.n) && (rows == w.rows || c.Count == nil),
			fmt.Sprintf("%d: %s", w.n, w.rows), fmt.Sprintf("%s: %s", failSay(c), rows))
		z := failCount(zeros, w.kind)
		g.check(axis, "the pod that did nothing: "+name, failIs(s, z, 0), "0", failSay(z))
	}
	unwatched := 0
	for _, k := range s.Kinds {
		if k.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_NOT_IMPLEMENTED && failCount(mine, k.Kind).Count == nil {
			unwatched++
		}
	}
	g.check(axis, "the kinds this ptop does not record are listed, with no count", unwatched == 4, "4", strconv.Itoa(unwatched))

	// What stands in the way of a count takes it away.
	before := sum(&pb.SummarizeRequest{From: timestamppb.New(from.Add(-time.Hour)), To: window.To, PodUids: []string{pod.uid}})
	late := failCount(before.GetWorkloads()[0], pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL)
	g.check(axis, "a window older than the ring has no count", late.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_NOT_COVERED &&
		late.Count == nil && late.GetAtLeast() == 1, "NOT_COVERED, at least 1", failSay(late))
	ns, _ := strconv.ParseInt(half, 10, 64)
	cut := failCount(sum(&pb.SummarizeRequest{From: timestamppb.New(time.Unix(0, ns)), To: window.To, PodUids: []string{pod.uid}}).GetWorkloads()[0],
		pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE)
	const after = failRefused/2 + failGiveUps // the half
	bounded := cut.Count != nil && *cut.Count == after || cut.Count == nil && cut.GetAtLeast() >= 1 && cut.GetAtLeast() <= after && cut.GetAtMost() >= after
	g.check(axis, "failures counted across the window's start are bounded, not guessed", bounded,
		fmt.Sprintf("bounds around %d", after), failSay(cut))

	// The events themselves.
	h, events, err := nodeDump(rec, &pb.DumpRequest{From: window.From, To: window.To, PodUids: []string{pod.uid}, Kinds: []pb.NodeEventKind{
		pb.NodeEventKind_NODE_EVENT_KIND_EXIT, pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL,
		pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL, pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE,
	}})
	if err != nil {
		broken("dump the failures", err)
		return
	}
	var killer, limit, remote string
	for _, e := range events {
		if x := e.GetSignal(); x != nil && e.Process.GetPid() == uint32(entry) && x.Signal == "SIGKILL" {
			killer = fmt.Sprintf("%d in %s", x.SenderPid, x.SenderOwner.GetCgroupPath())
		}
		if o := e.GetOomKill(); o != nil {
			limit = fmt.Sprintf("%d by %s", o.Kill.Pid, o.LimitOwner.GetContainerId())
		}
		if c := e.GetConnectionFailure(); c != nil && c.Reason == "refused" {
			remote = c.Remote
		}
	}
	own, _ := os.ReadFile("/proc/self/cgroup")
	wantKiller := fmt.Sprintf("%d in %s", os.Getpid(), strings.TrimPrefix(strings.TrimSpace(string(own)), "0::"))
	g.check(axis, "the SIGKILL of the pod's entrypoint names who sent it", killer == wantKiller, wantKiller, killer)
	g.check(axis, "the OOM kill names its victim, and whose limit it was", limit == fmt.Sprintf("%d by %s", victim, greedy.cid),
		fmt.Sprintf("%d by %s", victim, greedy.cid), limit)
	g.check(axis, "a refused connect names where to", remote == nodeFailAddr+":1", nodeFailAddr+":1", remote)
	g.check(axis, "the dump is whole", h.Complete || len(h.Losses) > 0, "complete", fmt.Sprintf("complete %v, losses %v", h.Complete, h.Losses))

	checkFailuresOff(g, axis)
	checkDerivedExits(g, axis, cg)
}

// checkDerivedExits grades how a process's end is told from a thread's before
// 6.16: every thread of one that exits together can look like the last.
func checkDerivedExits(g *grader, axis string, cg *os.File) {
	defer bpf.DeriveGroupDeadForSelftest()()
	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true}})
	if err != nil {
		g.broken(axis, "start a recorder on the path before 6.16", err)
		return
	}
	defer rec.Close()
	// About one process in 70 is told twice without the rule.
	const batch, batches, planted = 24, 13, 24 * 13
	for range batches {
		if err := exitCrowds(batch, cg); err != nil {
			g.broken(axis, "a process with threads", err)
			return
		}
	}
	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{CgroupIds: []uint64{cgroupID(cg.Name())}})
	if err != nil {
		g.broken(axis, "a summary", err)
		return
	}
	c := failCount(s.Workloads[0], pb.NodeEventKind_NODE_EVENT_KIND_EXIT)
	want := fmt.Sprintf("%d×code 3", planted)
	g.check(axis, "before 6.16: each process with threads ends once", failIs(s, c, planted) && failRows(c) == want,
		want, failSay(c)+": "+failRows(c))
}

// exitCrowds has n processes with many threads exit at once.
func exitCrowds(n int, cg *os.File) error {
	var kids []*exitsChild
	for range n {
		c, err := startExitsChild("exit3crowd", cg)
		if err != nil {
			return err
		}
		kids = append(kids, c)
	}
	for _, c := range kids {
		c.release()
	}
	for _, c := range kids {
		if _, err := c.wait(10 * time.Second); err != nil {
			return err
		}
	}
	return nil
}

// checkFailuresOff: a class that is not wanted costs nothing, and its kinds are
// not zeros.
func checkFailuresOff(g *grader, axis string) {
	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true}})
	if err != nil {
		g.broken(axis, "start a recorder without the failures", err)
		return
	}
	defer rec.Close()
	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{CgroupIds: []uint64{1}})
	if err != nil || len(s.Workloads) != 1 {
		g.broken(axis, "a summary without the failures", fmt.Errorf("%v, %v", s, err))
		return
	}
	got := map[string]int{}
	for _, c := range s.Workloads[0].Counts {
		if c.Kind >= pb.NodeEventKind_NODE_EVENT_KIND_EXIT && c.Kind <= pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR || c.Kind == pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE {
			got[strings.Fields(failSay(c))[0]]++
		}
	}
	g.check(axis, "with the class off its kinds say so", len(got) == 1 && got["DISABLED"] == 8, "map[DISABLED:8]", fmt.Sprint(got))
}

func failCgroups(base string, pod, greedy, quiet nodePod) error {
	for _, p := range []nodePod{pod, greedy, quiet} {
		if err := p.mkdir(); err != nil {
			return err
		}
	}
	for _, d := range []string{base, pod.slice()} {
		if err := os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+memory"), 0); err != nil {
			return err
		}
	}
	_ = os.WriteFile(filepath.Join(greedy.dir(), "memory.swap.max"), []byte("0"), 0) // absent without swap accounting
	return os.WriteFile(filepath.Join(greedy.dir(), "memory.max"), []byte(strconv.Itoa(oomLimit)), 0)
}

// failOOM has the pod's second container killed at its own limit.
func failOOM(p nodePod) (pid int, err error) {
	dir, err := os.Open(p.dir())
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	c, err := startExitsChild("oom", dir)
	if err != nil {
		return 0, err
	}
	c.release()
	st, err := c.wait(20 * time.Second)
	if err == nil && (!st.Signaled() || st.Signal() != syscall.SIGKILL) {
		err = fmt.Errorf("the greedy container ended with %v, not by a SIGKILL", st)
	}
	return c.cmd.Process.Pid, err
}

func cgroupID(dir string) uint64 {
	var st unix.Stat_t
	_ = unix.Stat(dir, &st)
	return st.Ino
}

// nextInterval waits for the kernel's next counting interval to begin.
func nextInterval() {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	time.Sleep(failEvery - time.Duration(ts.Nano())%failEvery + time.Millisecond)
}

func failNames(s *pb.SummarizeResponse) string {
	var names []string
	for _, w := range s.Workloads {
		names = append(names, w.Owner.PodName+"/"+w.Owner.ContainerId[:min(4, len(w.Owner.ContainerId))])
	}
	return fmt.Sprint(names)
}

func failCount(w *pb.NodeWorkload, k pb.NodeEventKind) *pb.NodeKindCount {
	for _, c := range w.Counts {
		if c.Kind == k {
			return c
		}
	}
	return &pb.NodeKindCount{Kind: k}
}

// failIs grades a count: it is n. Or the kernel skipped runs of the program,
// which a busy host has it do (#236), and the count is withheld for it and
// short by no more than they are.
func failIs(s *pb.SummarizeResponse, c *pb.NodeKindCount, n uint64) bool {
	if c.Count != nil {
		return *c.Count == n
	}
	var skipped uint64
	for _, cov := range s.Coverage {
		for _, l := range cov.Losses {
			if l.SkippedRuns && l.Kind == c.Kind {
				skipped += l.Records
			}
		}
	}
	return c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST && skipped > 0 && c.GetAtLeast() <= n && c.GetAtLeast()+skipped >= n
}

func failSay(c *pb.NodeKindCount) string {
	if c.Count != nil {
		return fmt.Sprint(*c.Count)
	}
	s := strings.TrimPrefix(c.Absence.String(), "NODE_COUNT_ABSENCE_")
	if c.AtLeast != nil {
		s += fmt.Sprintf(" at least %d", *c.AtLeast)
	}
	if c.AtMost != nil {
		s += fmt.Sprintf(" at most %d", *c.AtMost)
	}
	return s
}

// failRows is a count's rows, in one line and in an order of their own.
func failRows(c *pb.NodeKindCount) string {
	var out []string
	for _, r := range c.Rows {
		var s string
		switch f := r.Fields.(type) {
		case *pb.NodeFailureRow_Exit:
			if s = f.Exit.Signal; f.Exit.Status != nil {
				s = fmt.Sprint("code ", *f.Exit.Status)
			}
			if f.Exit.NamespaceInit {
				s += " init"
			}
			if f.Exit.OomKilled {
				s += " oom"
			}
		case *pb.NodeFailureRow_Signal:
			s = f.Signal.Signal + " " + strings.ToLower(strings.TrimPrefix(f.Signal.Sender.String(), "SIGNAL_SENDER_"))
			if a := f.Signal.SenderAttribution; a != 0 {
				s += " " + strings.TrimPrefix(a.String(), "NODE_ATTRIBUTION_")
			}
		case *pb.NodeFailureRow_OomKill:
			s = fmt.Sprintf("%s, a %s's, %d", strings.ToLower(strings.TrimPrefix(f.OomKill.Scope.String(), "OOM_SCOPE_")),
				strings.TrimPrefix(f.OomKill.LimitAttribution.String(), "NODE_ATTRIBUTION_"), f.OomKill.LimitBytes)
		case *pb.NodeFailureRow_Connection:
			s = strings.TrimSpace(f.Connection.Reason + " " + f.Connection.Errno)
			if f.Connection.Handshake != (c.Kind == pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE) {
				s += " in the wrong phase"
			}
		case *pb.NodeFailureRow_Dns:
			s = strings.Join(strings.Fields(f.Dns.Outcome+" "+f.Dns.Rcode+f.Dns.Errno+" "+f.Dns.QueryType), " ")
		}
		out = append(out, fmt.Sprintf("%d×%s", r.Count, s))
	}
	// By what they are: the summary's own order is by count.
	slices.SortFunc(out, func(a, b string) int {
		_, a, _ = strings.Cut(a, "×")
		_, b, _ = strings.Cut(b, "×")
		return strings.Compare(a, b)
	})
	return strings.Join(out, ", ")
}

// runNodeFail is the pod's entrypoint. It plants a round for each line it
// reads, and answers with the time half of the refused connects were through.
func runNodeFail(spec string) {
	parkThreads(exitCrowd) // still ending when the end of their pid namespace kills all in it
	resetPort, fullPort, _ := strings.Cut(spec, ",")
	reset, _ := strconv.Atoi(resetPort)
	full, _ := strconv.Atoi(fullPort)
	in := bufio.NewReader(os.Stdin)
	for {
		if _, err := in.ReadString('\n'); err != nil {
			os.Exit(0)
		}
		half, err := plantFailures(reset, full)
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		fmt.Println(half)
	}
}

func plantFailures(reset, full int) (half int64, err error) {
	for _, p := range []struct {
		n    int
		sh   string
		want string
	}{
		{failExits, "exit 7", "exit status 7"},
		{failTerms, "kill -TERM $$", "signal: terminated"},
		{failCleans, "exit 0", ""},
	} {
		for range p.n {
			got := ""
			if err := exec.Command("sh", "-c", p.sh).Run(); err != nil {
				got = err.Error()
			}
			if got != p.want {
				return 0, fmt.Errorf("sh -c %q: %q", p.sh, got)
			}
		}
	}
	socket := func(flags int) (int, error) {
		return unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|flags, 0)
	}
	peer := [4]byte{127, 0, 0, 32}
	quietThread(func() {
		for i := range failRefused {
			if i == failRefused/2 {
				half = time.Now().UnixNano()
			}
			fd, e := socket(0)
			if e != nil {
				err = e
				return
			}
			if e := unix.Connect(fd, &unix.SockaddrInet4{Port: 1, Addr: peer}); e != unix.ECONNREFUSED {
				err = fmt.Errorf("connect to a closed port: %v", e)
			}
			_ = unix.Close(fd)
		}
		for range failResets {
			fd, e := socket(0)
			if e != nil {
				err = e
				return
			}
			if e := unix.Connect(fd, &unix.SockaddrInet4{Port: reset, Addr: peer}); e != nil {
				err = fmt.Errorf("connect to the peer that resets: %w", e)
			}
			_, _ = unix.Write(fd, []byte("x"))
			if _, e := unix.Read(fd, make([]byte, 1)); e != unix.ECONNRESET {
				err = fmt.Errorf("read from the peer that resets: %v", e)
			}
			_ = unix.Close(fd)
		}
		// The same reset, once the pod has closed its end: no failure of its.
		for range failLate {
			fd, e := socket(0)
			if e != nil {
				err = e
				return
			}
			if e := unix.Connect(fd, &unix.SockaddrInet4{Port: reset, Addr: peer}); e != nil {
				err = fmt.Errorf("connect to the peer that resets: %w", e)
			}
			_, _ = unix.Write(fd, []byte("late"))
			_ = unix.Close(fd)
		}
		for range failGiveUps {
			fd, e := socket(unix.SOCK_NONBLOCK)
			if e != nil {
				err = e
				return
			}
			if e := unix.Connect(fd, &unix.SockaddrInet4{Port: full, Addr: [4]byte{127, 0, 0, 1}}); e != unix.EINPROGRESS {
				err = fmt.Errorf("connect to a full queue: %v", e)
			}
			_ = unix.Close(fd)
		}
	})
	return half, err
}
