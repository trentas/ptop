//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodebudget: node mode stays within what it may cost (#220) ────────────
//
// Another process opens and resets connections as fast as it can. With a
// budget nothing reaches, the case reads what recording that costs, and checks
// the programs' part of it against the kernel's own account of their run time.
// Then the budget is a fraction of that cost, so the flood is a fixed number
// of times over it on any host: over twice, which is the hard stop, and under
// the six times that spend the burst before the hard stop's third reading.
//
// A host that slows down in between does not hold the flood there: CI's fell to
// twice the budget, the burst ran out first and DNS went alone, as it should.
// So the case reads the load as well, and when no hard stop was due it is taken
// again. One that was due and did not come is a failure.
//
// All along a client asks for dumps without a pause. What that costs ptop is
// far past the budget, and must neither shed nor keep anything off.
//
// While the connections and the credential changes are off, planted execs must
// all be in a dump, and the dump must say what was not watched. When the flood
// ends both must come back, and planted connects be read again.

const (
	nodeFloodPeer = "nodeflood"
	nodeBackAddr  = "127.0.0.32"

	nodeBudgetEvery = 200 * time.Millisecond
	nodeBudgetOff   = 2 * time.Second
	nodeFloodOver   = 3.5 // times the budget

	nodeHardTimes    = 2 // times the budget, for so many readings in a row
	nodeHardReadings = 3
)

// hardStopDue says the last readings before a shed, in % of a core, were all
// past the hard stop.
func hardStopDue(readings []float64, budget float64) bool {
	if len(readings) < nodeHardReadings {
		return false
	}
	return slices.Min(readings[len(readings)-nodeHardReadings:]) > nodeHardTimes*budget
}

// runNodeFlood opens connections to a listener of its own until its stdin
// closes.
func runNodeFlood() {
	go func() {
		_, _ = os.Stdin.Read(make([]byte, 1))
		os.Exit(0)
	}()
	ln, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
	lo := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if err == nil {
		err = errors.Join(unix.Bind(ln, lo), unix.Listen(ln, 128))
	}
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	sa, _ := unix.Getsockname(ln)
	fmt.Println("flooding")
	for {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			continue
		}
		_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
		if unix.Connect(fd, sa) == nil {
			if c, _, err := unix.Accept(ln); err == nil {
				_ = unix.Close(c)
			}
		}
		_ = unix.Close(fd)
	}
}

func startNodeFlood() (stop func(), err error) {
	cmd := peerCmd(nodeFloodPeer)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop = func() { _ = in.Close(); _ = cmd.Wait() }
	line := make([]byte, 64)
	n, err := out.Read(line)
	if s := strings.TrimSpace(string(line[:n])); s != "flooding" {
		stop()
		return nil, fmt.Errorf("the flood said %q: %w", s, err)
	}
	return stop, nil
}

func checkNodeBudget(g *grader, _ int) { g.again("nodebudget", nodeBudgetRound) }

func nodeBudgetRound(g *grader) (inTheWay string) {
	const axis = "nodebudget"
	stop, err := startNodeFlood()
	if err != nil {
		g.broken(axis, "the flood", err)
		return
	}
	defer func() { stop() }()
	cost, ok := gradeNodeCost(g, axis)
	if !ok {
		return
	}

	budget := cost / nodeFloodOver
	rec, err := node.Start(node.Options{Budget: node.Budget{
		MaxCPUPct: budget, MaxMemoryBytes: 4 << 30, Every: nodeBudgetEvery, Cooldown: nodeBudgetOff,
	}})
	if err != nil {
		g.broken(axis, "start the recorder", err)
		return
	}
	defer rec.Close()
	started := time.Now()
	sheds := func(from time.Time) []*pb.NodeShed {
		h, _, err := nodeDump(rec, &pb.DumpRequest{Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_EXEC}, From: timestamppb.New(from)})
		if err != nil {
			return nil
		}
		return h.Sheds
	}
	// What the recorder read up to its first shed. Nothing is read for the 0.4s
	// that letting DNS go takes, so the last one here is the one that shed. To
	// ask for the sheds is a dump, so not before the others.
	const alone = 3 * nodeBudgetEvery // ptop's own cost, before anybody asks
	loads := make(chan []float64, 1)
	go func() {
		var read []float64
		for shed := false; !shed && time.Since(started) < 12*time.Second; {
			shed = time.Since(started) >= alone && len(sheds(time.Now())) > 0
			b := rec.Budget() // after the sheds, or the reading that shed is missed
			if l := b.GetProgramsCpuPct() + b.GetPtopCpuPct(); l > 0 && (len(read) == 0 || l != read[len(read)-1]) {
				read = append(read, l)
			}
			time.Sleep(nodeBudgetEvery / 10)
		}
		loads <- read
	}()
	time.Sleep(alone)
	// A client that never stops asking, to the end.
	asking := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-asking:
				return
			default:
				sheds(time.Now())
			}
		}
	}()
	defer func() { close(asking); <-done }()
	off := func() bool { return len(sheds(time.Now())) >= 4 }
	allOff := waitUntil(10*time.Second, off)
	read := <-loads
	if !hardStopDue(read, budget) {
		inTheWay = fmt.Sprintf("the flood did not hold over %d times the budget of %.1f%%: it read %.1f", nodeHardTimes, budget, read)
	}
	if !allOff {
		g.check(axis, "a flood over twice the budget sheds", false, "all but the execs off", fmt.Sprintf("%v after 10s", sheds(started)))
		return
	}

	// Off, and the flood goes on.
	const execs = 20
	from := time.Now()
	for range execs {
		if err := exec.Command("true").Run(); err != nil {
			g.broken(axis, "the planted execs", err)
			return
		}
	}
	to := time.Now()
	h, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), To: timestamppb.New(to)})
	if err != nil {
		g.broken(axis, "dump", err)
		return
	}
	var kinds []string
	reasons := map[pb.NodeShedReason]int{}
	for _, s := range h.Sheds {
		for _, k := range s.Kinds {
			kinds = append(kinds, strings.TrimPrefix(k.String(), "NODE_EVENT_KIND_"))
		}
		reasons[s.Reason]++
	}
	want := []string{"DNS_FAILURE", "EXIT", "CLEAN_EXIT", "SIGNAL", "OOM_KILL", "CONNECT_FAILURE", "RESET", "SOCK_ERROR", "CONNECT", "ACCEPT", "CRED_CHANGE"}
	g.check(axis, "a flood over twice the budget sheds everything but the execs, at once",
		slices.Equal(kinds, want) && reasons[pb.NodeShedReason_NODE_SHED_REASON_HARD_STOP] == len(h.Sheds),
		fmt.Sprintf("%v, by the hard stop", want), fmt.Sprintf("%v, %v", kinds, reasons))
	g.check(axis, "a window that overlaps it says so", !h.Complete && h.Probe.State == pb.ProbeState_PROBE_STATE_PARTIAL &&
		strings.Contains(h.Probe.Detail, "DNS, failures, connections, credential changes"),
		"incomplete, partial, naming the four", fmt.Sprintf("complete %v, %v: %s", h.Complete, h.Probe.State, h.Probe.Detail))
	planted, other := 0, 0
	for _, e := range events {
		switch {
		case e.GetExec() != nil && strings.HasSuffix(e.GetExec().Path, "/true"):
			planted++
		case e.GetExec() == nil:
			other++
		}
	}
	g.check(axis, "the execs planted meanwhile are all there, and nothing shed is", planted == execs && other == 0,
		fmt.Sprintf("%d execs, 0 of the rest", execs), fmt.Sprintf("%d execs, %d of the rest", planted, other))
	hx, _, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), To: timestamppb.New(to), Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_EXEC}})
	g.check(axis, "the execs alone are a whole window", err == nil && hx.GetComplete(), "complete", fmt.Sprintf("complete %v, %v", hx.GetComplete(), err))

	stop()
	stop = func() {}
	back := func() bool {
		return len(sheds(time.Now())) == 0
	}
	if !waitUntil(30*time.Second, back) {
		g.check(axis, "the flood over, all are watched again", false, "every shed ended", fmt.Sprintf("%v after 30s", sheds(started)))
		return
	}
	s := sheds(started)
	least := time.Hour
	for _, x := range s {
		least = min(least, x.To.AsTime().Sub(x.From.AsTime()))
	}
	g.check(axis, "the flood over, all are watched again, no sooner than the cooldown", len(s) == 4 && least >= nodeBudgetOff-nodeBudgetEvery,
		fmt.Sprintf("4 sheds, each of %v or more, less a reading", nodeBudgetOff), fmt.Sprintf("%d sheds, the shortest %v", len(s), least.Round(time.Millisecond)))
	from = time.Now()
	const connects = 50
	for range connects {
		if c, err := net.Dial("tcp4", nodeBackAddr+":1"); err == nil {
			_ = c.Close()
		}
	}
	h, events, err = nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now())})
	if err != nil {
		g.broken(axis, "dump", err)
		return
	}
	n := 0
	for _, e := range events {
		if strings.HasPrefix(e.GetConnection().GetRemote(), nodeBackAddr+":") {
			n++
		}
	}
	g.check(axis, "connects after that are read, in a whole window", n == connects && h.Complete && len(h.Sheds) == 0,
		fmt.Sprintf("%d, complete, no sheds", connects), fmt.Sprintf("%d, complete %v, %d sheds", n, h.Complete, len(h.Sheds)))
	return
}

// gradeNodeCost reads what the flood costs under a budget it cannot reach, and
// grades the programs' part against the kernel's run-time statistics.
func gradeNodeCost(g *grader, axis string) (total float64, ok bool) {
	stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
	if err != nil {
		g.broken(axis, "the kernel's program statistics", err)
		return 0, false
	}
	defer stats.Close()
	since := lastProgramID()
	tr, err := bpf.OpenNodeTracer(bpf.NodeOptions{Core: true, Failures: true})
	if err != nil {
		g.broken(axis, "open the tracer", err)
		return 0, false
	}
	time.Sleep(200 * time.Millisecond)
	// The closest of three readings. The kernel times every run and ptop one in
	// 64, so a few runs that a busy host held up for milliseconds are in the
	// first and not in the second. An error of ptop's own is in all three.
	//
	// The kernel's count is read before and after each of ptop's, so ptop's runs
	// are between two of the kernel's whatever held the reads up (#339). The
	// narrowest of the readings says the most.
	var runs, runsMin, runsMax, ns, kns float64
	const narrow = 1.05 // the most the kernel's two may differ by
	for try := range 3 {
		before0, kerr0 := nodeProgramStats(since)
		c0, err0 := tr.Cost()
		after0, kerr1 := nodeProgramStats(since)
		time.Sleep(1500 * time.Millisecond)
		before1, kerr2 := nodeProgramStats(since)
		c1, err1 := tr.Cost()
		after1, kerr3 := nodeProgramStats(since)
		if err := errors.Join(err0, err1, kerr0, kerr1, kerr2, kerr3); err != nil {
			tr.Close()
			g.broken(axis, "the programs' cost", err)
			return 0, false
		}
		lo, hi := float64(before1.runs-after0.runs), float64(after1.runs-before0.runs)
		if try == 0 || hi/lo < runsMax/runsMin {
			runs, runsMin, runsMax = float64(c1.Runs-c0.Runs), lo, hi
		}
		n, knsec := c1.Ns-c0.Ns, float64(after1.ns-after0.ns)
		if try == 0 || math.Abs(n/knsec-1) < math.Abs(ns/kns-1) {
			ns, kns = n, knsec
		}
		if within(ns, kns, 0.35) && runsMax <= narrow*runsMin {
			break
		}
	}
	tr.Close()
	g.check(axis, "the programs' runs, against the kernel's count",
		runsMin > 1000 && runsMax <= narrow*runsMin && runs >= 0.98*runsMin && runs <= 1.02*runsMax,
		fmt.Sprintf("%.0f to %.0f ± 2%%, the two within 5%%", runsMin, runsMax), fmt.Sprintf("%.0f", runs))
	g.check(axis, "the programs' time, against the kernel's", within(ns, kns, 0.35),
		fmt.Sprintf("%.1f ms ± 35%%", kns/1e6), fmt.Sprintf("%.1f ms", ns/1e6))

	rec, err := node.Start(node.Options{Budget: node.Budget{MaxCPUPct: 1e6, MaxMemoryBytes: 4 << 30, Every: nodeBudgetEvery}})
	if err != nil {
		g.broken(axis, "start a recorder with no limit", err)
		return 0, false
	}
	defer rec.Close()
	// The second half of 2s: the first is the attach's.
	time.Sleep(time.Second)
	var sum float64
	const readings = 5
	for range readings {
		time.Sleep(nodeBudgetEvery)
		b := rec.Budget()
		sum += b.GetProgramsCpuPct() + b.GetPtopCpuPct()
	}
	total = sum / readings
	if total <= 0 {
		g.broken(axis, "the recorder's own cost", errors.New("it reads 0 under a flood"))
		return 0, false
	}
	return total, true
}

type progStats struct{ runs, ns uint64 }

func nodeProgramStats(since ebpf.ProgramID) (progStats, error) {
	var out progStats
	seen := 0
	for id := since; ; {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return out, err
		}
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		if info, err := p.Info(); err == nil && strings.HasPrefix(info.Name, "handle_node_") {
			if st, err := p.Stats(); err == nil {
				out.runs += st.RunCount
				out.ns += uint64(st.Runtime)
				seen++
			}
		}
		_ = p.Close()
	}
	if seen == 0 {
		return out, errors.New("no program of node mode's is loaded")
	}
	return out, nil
}

func waitUntil(limit time.Duration, ok func() bool) bool {
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return true
		}
	}
	return ok()
}
