//go:build linux && ebpf

package main

import (
	_ "embed"
	"fmt"
	"maps"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/startup.c
var startupSource []byte

// ─── startup: from a command's exec to the first connection it takes (#243) ──
//
// `sh -c 'exec …'` runs a C program that says when each of its steps began and
// ended, on the probe's own clock. What it turns to is in this process, outside
// the tree: a resolver on 127.0.0.41, which answers after startupDNS, opens the
// dependency on 127.0.0.42 when asked for open.test, and has a client connect
// startupCall after it was asked for ready.test.
//
//   - serve: a query; two refused connects with a back-off; an answer that takes
//     startupReply; a child; a listener it checks itself; the client. Beside
//     them a thread parked in a futex, and one that burns 150ms and exits.
//   - stuck: a dependency whose accept queue is full, under a window of 2s: an
//     event loop gives up on it, and a thread does not.
//   - busy: a thread that wakes to a CPU another one spins on.
//   - work: no listener, and then one nobody but itself connects to, after an
//     exec from a thread that is not the leader.
//   - the serve again, with room for one address and two threads.
//
// The times add up exactly, not nearly: in a phase that two threads lived
// through, the categories are twice its length to the nanosecond.

const (
	startupDNS    = 120 * time.Millisecond
	startupReply  = 180 * time.Millisecond
	startupCall   = 200 * time.Millisecond
	startupWindow = 2 * time.Second
	// What a step's two stamps can miss of the kernel's: a thread preempted
	// between one and the call.
	startupSlack = 8 * time.Millisecond
)

// span is one step of the plant, as the program saw it.
type span struct{ from, to int64 }

func (s span) len() time.Duration { return time.Duration(s.to - s.from) }

// startupSteps reads what the program printed.
func startupSteps(out string) (map[string][]span, error) {
	steps := map[string][]span{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] == "error" {
			return nil, fmt.Errorf("the program said %q", l)
		}
		a, _ := strconv.ParseInt(f[1], 10, 64)
		b, _ := strconv.ParseInt(f[2], 10, 64)
		steps[f[0]] = append(steps[f[0]], span{a, b})
	}
	return steps, nil
}

func monotonicNow() int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return ts.Nano()
}

// freePort is a TCP port of 127.0.0.42 nobody listens on.
func freePort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.42:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func checkStartup(g *grader, _ int) {
	const axis = "startup"
	dir, err := os.MkdirTemp("", "ptop-selftest-startup-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "startup", startupSource, []string{"-O1", "-g", "-pthread"})
	if err != nil {
		g.broken(axis, "build startup.c", err)
		return
	}
	for _, m := range treeMemberships {
		checkStartupServe(g, axis, bin, m)
		checkStartupWork(g, axis, bin, m, 0)
	}
	checkStartupWork(g, axis, bin, treeMemberships[0], 1)
	checkStartupStuck(g, axis, bin)
	checkStartupBusy(g, axis, bin)
	checkStartupLost(g, axis, bin)
}

// startupRun is one start: its document, the program's steps and its exit.
type startupRun struct {
	doc    *pb.Startup
	steps  map[string][]span
	called span // the client's connect()
}

// runStartup runs the plant under ptop, with the outside it turns to.
func runStartup(m treeMembership, bin, args string, window time.Duration) (startupRun, error) {
	return startupAmong(args, func(args string) (*pb.Startup, string, error) {
		run, out, stderr, err := runTreeWith(m, []string{"/bin/sh", "-c", "exec " + bin + " " + args},
			collector.SetConfig{Disable: onlySubsystems(collector.SubsystemStartup, collector.SubsystemLifecycle), StartupWindow: window}, nil, nil)
		if err != nil {
			return nil, "", fmt.Errorf("%w (%s)", err, stderr)
		}
		if doc := run.Report.GetStartup(); doc != nil {
			return doc, out, nil
		}
		for _, p := range run.Report.GetTarget().GetProbes() {
			if p.GetName() == collector.SubsystemStartup {
				return nil, "", fmt.Errorf("no startup document in the report; the probe is %v: %s", p.GetState(), p.GetDetail())
			}
		}
		return nil, "", fmt.Errorf("no startup document in the report, and no such probe")
	})
}

// startupAmong starts what the plant turns to, and then the plant.
func startupAmong(args string, start func(args string) (doc *pb.Startup, out string, err error)) (startupRun, error) {
	var r startupRun
	dep, err := freePort()
	if err != nil {
		return r, err
	}
	port, err := freePort()
	if err != nil {
		return r, err
	}
	var opened net.Listener
	called := make(chan span, 1)
	dns, err := startDNSServer("127.0.0.41", func(name string, _ uint16, _ bool) dnsReply {
		switch name {
		case "open.test":
			l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.42:%d", dep))
			if err != nil {
				return dnsReply{drop: true}
			}
			opened = l
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				b := make([]byte, 16)
				n, _ := c.Read(b)
				time.Sleep(startupReply)
				_, _ = c.Write(b[:n])
				_, _ = c.Read(b)
				_ = c.Close()
			}()
			return dnsReply{records: true}
		case "ready.test":
			go func() {
				time.Sleep(startupCall)
				s := span{from: monotonicNow()}
				if c, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
					s.to = monotonicNow()
					_ = c.Close()
				}
				called <- s
			}()
			return dnsReply{records: true}
		}
		return dnsReply{records: true, after: startupDNS}
	})
	if err != nil {
		return r, err
	}
	defer dns.close()
	args = strings.NewReplacer("DEP", strconv.Itoa(dep), "PORT", strconv.Itoa(port)).Replace(args)
	doc, out, err := start(args)
	if opened != nil {
		_ = opened.Close()
	}
	if err != nil {
		return r, err
	}
	if r.steps, err = startupSteps(out); err != nil {
		return r, err
	}
	select {
	case r.called = <-called:
	default:
	}
	r.doc = doc
	return r, nil
}

// milestones is the kinds of a document's, in order.
func (r startupRun) milestones() string {
	var out []string
	for _, m := range r.doc.GetMilestones() {
		out = append(out, strings.ToLower(strings.TrimPrefix(m.GetKind().String(), "STARTUP_MILESTONE_KIND_")))
	}
	return strings.Join(out, " ")
}

func (r startupRun) offset(k pb.StartupMilestoneKind) int64 {
	for _, m := range r.doc.GetMilestones() {
		if m.GetKind() == k {
			return int64(m.GetOffsetNs())
		}
	}
	return -1
}

// sum is a time's categories together.
func startupSum(t *pb.StartupTime) uint64 {
	return t.GetOnCpuNs() + t.GetRunnableNs() + t.GetSleepingNs() + t.GetNetworkNs() + t.GetDiskNs() + t.GetOtherNs() + t.GetUnclassifiedNs()
}

func startupOtherSum(o *pb.StartupOther) uint64 {
	return o.GetLockNs() + o.GetPollNs() + o.GetFaultNs() + o.GetAcceptNs() + o.GetChildNs() + o.GetLocalSocketNs() + o.GetOtherNs()
}

func msOf(ns uint64) string { return fmt.Sprintf("%.2fms", float64(ns)/1e6) }

// within grades a time against what was asked for and what the program saw.
func (g *grader) within(axis, claim string, got uint64, lo, hi time.Duration) {
	hi += startupSlack
	g.check(axis, claim, time.Duration(got) >= lo-time.Millisecond && time.Duration(got) <= hi,
		fmt.Sprintf("%.2f to %.2fms", float64(lo)/1e6, float64(hi)/1e6), msOf(got))
}

func lens(ss []span) (d time.Duration) {
	for _, s := range ss {
		d += s.len()
	}
	return d
}

// startupAddsUp grades what holds of every document, whatever the program did.
func startupAddsUp(g *grader, axis, label string, d *pb.Startup) {
	var walls, sums uint64
	whole := true
	for _, p := range d.GetPhases() {
		walls += p.GetWallNs()
		sums += startupSum(p.GetTime())
		whole = whole && p.GetTime().GetOtherNs() == startupOtherSum(p.GetTime().GetOther())
	}
	g.check(axis, label+": the phases' lengths are the window's, and their times the total's, to the nanosecond",
		walls == d.GetDurationNs() && sums == startupSum(d.GetTotal()) && whole && walls > 0,
		fmt.Sprintf("%d and %d", d.GetDurationNs(), startupSum(d.GetTotal())), fmt.Sprintf("%d and %d", walls, sums))
}

func depLine(d *pb.StartupDependency) string {
	return fmt.Sprintf("%s %d attempts: %d established, %d refused, %d timed out, %d unreachable, %d abandoned, %d failed, %d pending, %d reset; %d retries",
		d.GetProtocol(), d.GetAttempts(), d.GetEstablished(), d.GetRefused(), d.GetTimedOut(), d.GetUnreachable(), d.GetAbandoned(),
		d.GetFailed(), d.GetPending(), d.GetReset_(), d.GetRetries())
}

func (r startupRun) deps() (map[string]string, map[string]*pb.StartupDependency) {
	lines, by := map[string]string{}, map[string]*pb.StartupDependency{}
	for _, d := range r.doc.GetDependencies() {
		// The ports are the kernel's choice; the addresses are the case's.
		ip, _, _ := strings.Cut(d.GetAddress(), ":")
		lines[ip], by[ip] = depLine(d), d
	}
	return lines, by
}

func checkStartupServe(g *grader, axis, bin string, m treeMembership) {
	r, err := runStartup(m, bin, "serve DEP PORT", 0)
	if err != nil {
		g.broken(axis, m.label+": the server's start", err)
		return
	}
	gradeStartupServe(g, axis, m.label, r)
}

func gradeStartupServe(g *grader, axis, label string, r startupRun) {
	d, s := r.doc, r.steps
	claim := func(c string) string { return label + ", serve: " + c }
	startupAddsUp(g, axis, label+", serve", d)

	g.check(axis, claim("it ends at the connection from outside, not at the program's own, and nothing was lost"),
		d.GetEnd() == pb.StartupEnd_STARTUP_END_ACCEPTED && d.GetSelfConnections() == 1 && d.GetNoAccept() == 0 &&
			d.GetThreads() == 4 && d.GetExecs() == 2 && d.GetLost().String() == (&pb.StartupLost{}).String(),
		"ACCEPTED, 1 of its own, 4 threads, 2 execs, lost {}",
		fmt.Sprintf("%v, %d of its own, %d threads, %d execs, lost {%v}", d.GetEnd(), d.GetSelfConnections(), d.GetThreads(), d.GetExecs(), d.GetLost()))
	const want = "exec exec first_dns first_connect listen first_accept"
	g.check(axis, claim("the milestones, the shell's exec first"), r.milestones() == want, want, r.milestones())

	// The document counts from the first exec, whose time the program cannot
	// know. The query gives it: sent between its first stamp and its last.
	dns := s["dns"][0]
	zero := span{dns.from - r.offset(pb.StartupMilestoneKind_STARTUP_MILESTONE_KIND_FIRST_DNS), 0}
	for _, c := range []struct {
		what string
		kind pb.StartupMilestoneKind
		at   span
	}{
		{"the first connect()", pb.StartupMilestoneKind_STARTUP_MILESTONE_KIND_FIRST_CONNECT, s["connect"][0]},
		{"the listen()", pb.StartupMilestoneKind_STARTUP_MILESTONE_KIND_LISTEN, s["listen"][0]},
		{"the client's connection", pb.StartupMilestoneKind_STARTUP_MILESTONE_KIND_FIRST_ACCEPT, r.called},
	} {
		at := zero.from + r.offset(c.kind)
		g.check(axis, claim(c.what+" is where its caller's clock has it"),
			at >= c.at.from-int64(startupSlack) && at <= c.at.to+int64(startupSlack),
			fmt.Sprintf("0 to %.2fms after the call began", float64(c.at.len())/1e6), fmt.Sprintf("%.2fms", float64(at-c.at.from)/1e6))
	}

	lines, by := r.deps()
	wantDeps := map[string]string{
		"127.0.0.41": depLine(&pb.StartupDependency{Protocol: "udp"}),
		"127.0.0.42": depLine(&pb.StartupDependency{Protocol: "tcp", Attempts: 3, Refused: 2, Established: 1, Retries: 2}),
		"127.0.0.1":  depLine(&pb.StartupDependency{Protocol: "tcp", Attempts: 1, Established: 1}),
	}
	g.check(axis, claim("each address, its attempts, what became of them, and the retries"),
		maps.Equal(lines, wantDeps), showMap(wantDeps), mapDiff(lines, wantDeps))
	g.within(axis, claim("the wait on the dependency is its answer's"), by["127.0.0.42"].GetWaitedNs(), startupReply, s["answer"][0].len())
	g.within(axis, claim("the wait on the resolver, in polls of its socket, is its answers'"), by["127.0.0.41"].GetWaitedNs(),
		startupDNS, lens(s["dns"])+lens(s["open"])+lens(s["ready"]))

	t := d.GetTotal()
	g.within(axis, claim("sleeping is the back-off's, the child's and the last nap"), t.GetSleepingNs(), 400*time.Millisecond, lens(s["backoff"])+lens(s["childnap"]))
	g.within(axis, claim("waiting for the child is what was left of its nap"), t.GetOther().GetChildNs(),
		time.Duration(s["childnap"][0].to-s["child"][0].from), s["child"][0].len())
	g.within(axis, claim("waiting for a caller is what the client made it wait"), t.GetOther().GetAcceptNs(),
		time.Duration(r.called.from-s["accept"][0].from)-startupSlack, time.Duration(r.called.to-s["accept"][0].from))
	g.within(axis, claim("on a CPU: the burner, and the rest by the process's own clock"), t.GetOnCpuNs(),
		150*time.Millisecond, time.Duration(s["cpu"][0].to)+startupSlack)
	g.check(axis, claim("nothing is unclassified, and no network wait is without its address"),
		t.GetUnclassifiedNs() == 0 && t.GetNetworkUnattributedNs() == 0 && t.GetNetworkNs() > 0, "0, 0",
		fmt.Sprintf("%s, %s", msOf(t.GetUnclassifiedNs()), msOf(t.GetNetworkUnattributedNs())))

	// The main thread and the parked one, all through the last phase.
	ph := d.GetPhases()
	if len(ph) != 5 {
		g.check(axis, claim("phases"), false, "5", strconv.Itoa(len(ph)))
		return
	}
	last, first := ph[4], ph[0]
	g.check(axis, claim("the shell alone, then two threads after the listen: their time is once and twice the phase's, exactly"),
		startupSum(first.GetTime()) == first.GetWallNs() && startupSum(last.GetTime()) == 2*last.GetWallNs(),
		fmt.Sprintf("%d, %d", first.GetWallNs(), 2*last.GetWallNs()), fmt.Sprintf("%d, %d", startupSum(first.GetTime()), startupSum(last.GetTime())))
	g.check(axis, claim("one wait across every milestone is divided at each: the parked thread's, whole in the last phase"),
		last.GetTime().GetOther().GetLockNs() == last.GetWallNs(), msOf(last.GetWallNs()), msOf(last.GetTime().GetOther().GetLockNs()))
	g.within(axis, claim("the phase of the first query: the wait on the resolver is in it, and the dependency's is not"),
		ph[2].GetTime().GetNetworkNs(), startupDNS, s["dns"][0].len())
}

func checkStartupWork(g *grader, axis, bin string, m treeMembership, listen int) {
	args, label, why := "work 0", m.label+", work", pb.StartupNoAccept_STARTUP_NO_ACCEPT_NO_LISTENER
	want := "exec exec exit"
	if listen > 0 {
		args, label, why = "again PORT", m.label+", work, a listener nobody calls", pb.StartupNoAccept_STARTUP_NO_ACCEPT_NO_CONNECTION
		want = "exec exec exec listen first_connect exit"
	}
	r, err := runStartup(m, bin, args, 0)
	if err != nil {
		g.broken(axis, label, err)
		return
	}
	d, s, t := r.doc, r.steps, r.doc.GetTotal()
	startupAddsUp(g, axis, label, d)
	g.check(axis, label+": it ends at the exit, with its code, and why nobody was accepted",
		d.GetEnd() == pb.StartupEnd_STARTUP_END_EXITED && d.GetExit().GetStatus() == 3 && d.GetExit().GetSignal() == "" &&
			d.GetNoAccept() == why && r.milestones() == want && d.GetSelfConnections() == uint64(listen),
		fmt.Sprintf("EXITED 3, %v, %s, %d of its own", why, want, listen),
		fmt.Sprintf("%v %d%s, %v, %s, %d of its own", d.GetEnd(), d.GetExit().GetStatus(), d.GetExit().GetSignal(), d.GetNoAccept(), r.milestones(), d.GetSelfConnections()))
	if listen > 0 {
		last := d.GetPhases()[len(d.GetPhases())-1]
		g.check(axis, label+": an exec from a thread that is not the leader: the program is that thread, under the leader's pid, and its time goes on",
			d.GetExecs() == 3 && d.GetThreads() == 2 && startupSum(last.GetTime()) == last.GetWallNs(),
			fmt.Sprintf("3 execs, 2 threads, %d", last.GetWallNs()),
			fmt.Sprintf("%d execs, %d threads, %d", d.GetExecs(), d.GetThreads(), startupSum(last.GetTime())))
		return
	}
	g.within(axis, label+": a nap is sleeping", t.GetSleepingNs(), 100*time.Millisecond, s["nap"][0].len())
	g.within(axis, label+": a poll of two fds is a poll", t.GetOther().GetPollNs(), 100*time.Millisecond, s["poll"][0].len())
	g.within(axis, label+": a unix socket is not the network", t.GetOther().GetLocalSocketNs(), 100*time.Millisecond, s["local"][0].len())
	g.check(axis, label+": no network, no dependency", t.GetNetworkNs() == 0 && len(d.GetDependencies()) == 0,
		"0, none", fmt.Sprintf("%s, %d", msOf(t.GetNetworkNs()), len(d.GetDependencies())))
	g.check(axis, label+": one thread: its time is the window's, exactly", startupSum(t) == d.GetDurationNs(),
		strconv.FormatUint(d.GetDurationNs(), 10), strconv.FormatUint(startupSum(t), 10))
}

func checkStartupStuck(g *grader, axis, bin string) {
	const label = "stuck"
	full, stop, err := startServingPeer(backlogPeer)
	if err != nil {
		g.broken(axis, "a full accept queue", err)
		return
	}
	defer stop()
	r, err := runStartup(treeMemberships[0], bin, fmt.Sprintf("stuck %d", full), startupWindow)
	if err != nil {
		g.broken(axis, label, err)
		return
	}
	d, s, t := r.doc, r.steps, r.doc.GetTotal()
	startupAddsUp(g, axis, label, d)
	g.check(axis, label+": it ends when its time is up, and says so",
		d.GetEnd() == pb.StartupEnd_STARTUP_END_DEADLINE && d.GetDurationNs() == uint64(startupWindow) &&
			d.GetLimitNs() == uint64(startupWindow) && d.GetNoAccept() == pb.StartupNoAccept_STARTUP_NO_ACCEPT_NO_LISTENER &&
			r.milestones() == "exec exec first_connect",
		"DEADLINE at 2s, NO_LISTENER, exec exec first_connect",
		fmt.Sprintf("%v at %v, %v, %s", d.GetEnd(), time.Duration(d.GetDurationNs()), d.GetNoAccept(), r.milestones()))
	lines, by := r.deps()
	want := map[string]string{"127.0.0.1": depLine(&pb.StartupDependency{Protocol: "tcp", Attempts: 2, Abandoned: 1, Pending: 1, Retries: 1})}
	g.check(axis, label+": the attempt given up on, and the one still open", maps.Equal(lines, want), showMap(want), mapDiff(lines, want))
	dep := by["127.0.0.1"]
	// The program's stamps against the window's end: the blocking connect
	// waits from its stamp on.
	// Not to the nanosecond: a milestone is written a few microseconds after it
	// happened, and an interval of another CPU's that ends in between is the
	// phase before's.
	if ph := d.GetPhases(); len(ph) == 3 {
		got, want := int64(startupSum(ph[2].GetTime())), int64(2*ph[2].GetWallNs())
		g.check(axis, label+": two threads to the end, one of them never still: nothing after the end is in their time",
			max(got-want, want-got) < int64(time.Millisecond), msOf(uint64(want))+" ±1ms", msOf(uint64(got)))
	}
	began := s["blocking"][0].from - (s["abandoned"][0].from - r.offset(pb.StartupMilestoneKind_STARTUP_MILESTONE_KIND_FIRST_CONNECT))
	left := startupWindow - time.Duration(began)
	g.within(axis, label+": the thread waits on it to the end", dep.GetWaitedNs(), left-startupSlack, left)
	g.within(axis, label+": the event loop's wait is a poll, and its attempt's time the address's all the same", dep.GetConnectNs()-dep.GetWaitedNs(),
		200*time.Millisecond, s["abandoned"][0].len())
	g.within(axis, label+": the event loop's wait", t.GetOther().GetPollNs(), 200*time.Millisecond, s["abandoned"][0].len())
}

func checkStartupBusy(g *grader, axis, bin string) {
	const label = "busy"
	r, err := runStartup(treeMemberships[0], bin, "busy 0", 0)
	if err != nil {
		g.broken(axis, label, err)
		return
	}
	d, t, naps := r.doc, r.doc.GetTotal(), r.steps["busynap"]
	startupAddsUp(g, axis, label, d)
	// Each asked for 1ms, and what it took past that it waited for the CPU.
	asked := time.Duration(len(naps)) * time.Millisecond
	late := lens(naps) - asked
	g.check(axis, label+": from its wakeup on, a thread waits for a CPU, and is not asleep",
		late > 60*time.Millisecond && time.Duration(t.GetSleepingNs()) < asked+late/4 && time.Duration(t.GetRunnableNs()) > late/2,
		fmt.Sprintf("under %v asleep, over %v waiting (%d naps of 1ms took %v)", asked+late/4, late/2, len(naps), lens(naps)),
		fmt.Sprintf("%s asleep, %s waiting", msOf(t.GetSleepingNs()), msOf(t.GetRunnableNs())))
}

func checkStartupLost(g *grader, axis, bin string) {
	defer bpf.ShrinkStartupForSelftest(1, 2)()
	r, err := runStartup(treeMemberships[0], bin, "serve DEP PORT", 0)
	const label = "room for one address and two threads"
	if err != nil {
		g.broken(axis, label, err)
		return
	}
	d, t := r.doc, r.doc.GetTotal()
	startupAddsUp(g, axis, label, d)
	_, by := r.deps()
	g.check(axis, label+": what found no room is counted, and a wait on it is network without an address",
		d.GetLost().GetThreads() == 2 && d.GetLost().GetDependencies() >= 5 && len(by) == 1 && by["127.0.0.41"] != nil &&
			time.Duration(t.GetNetworkUnattributedNs()) >= startupReply-time.Millisecond,
		fmt.Sprintf("2 threads, 5 or more, the resolver alone, %v or more", startupReply),
		fmt.Sprintf("%d threads, %d, %d addresses, %s", d.GetLost().GetThreads(), d.GetLost().GetDependencies(), len(by), msOf(t.GetNetworkUnattributedNs())))
	g.check(axis, label+": the window still ends at its client", d.GetEnd() == pb.StartupEnd_STARTUP_END_ACCEPTED && d.GetSelfConnections() == 1,
		"ACCEPTED, 1 of its own", fmt.Sprintf("%v, %d", d.GetEnd(), d.GetSelfConnections()))
}
