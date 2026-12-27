//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodedns: the DNS queries that failed, on the whole machine (#237) ──────
//
// A pod asks planted resolvers, by each shape of call a library makes, names
// whose answers are known. A second pod is a cache, that asks for the first. A
// third asks for names that exist, 100 at once, past what a second recorder
// with a ring of one page can hold. This process asks too, and is no pod.
//
// Then a third recorder follows 200 queries a second at most, and has to
// estimate the failures of a pod that makes thousands.

const (
	nodeDNSPeer   = "nodedns:"
	nodeDNSUp     = "127.0.0.71"
	nodeDNSCache  = "127.0.0.72"
	nodeDNSNobody = "127.0.0.73"
	nodeDNSZone   = "nodedns.test"

	nodeDNSWalks   = 7
	nodeDNSDrops   = 2
	nodeDNSBurst   = 100  // at once: a resolver's socket holds ~270
	nodeDNSFlood   = 3000 // that fail, half of them names that do not exist
	nodeDNSFlooded = 500  // walks among them
	nodeDNSLimited = 200  // followed a second
)

// nodeDNSServe answers by what a name begins with.
func nodeDNSServe(name string, _ uint16, _ bool) dnsReply {
	if strings.HasSuffix(name, "cluster.local") {
		return dnsReply{rcode: 3}
	}
	switch name[:2] {
	case "sf":
		return dnsReply{rcode: 2}
	case "nx":
		return dnsReply{rcode: 3}
	case "ni":
		return dnsReply{rcode: 4}
	case "rf":
		return dnsReply{rcode: 5}
	case "dr":
		return dnsReply{drop: true}
	}
	return dnsReply{records: true}
}

func checkNodeDNS(g *grader, _ int) {
	// The programs can be preempted, and the kernel then skips another thread's
	// run on that CPU (#236). ptop says so, and withholds its counts.
	g.again("nodedns", nodeDNSRound)
}

func nodeDNSRound(g *grader) (inTheWay string) {
	const axis = "nodedns"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "queries attributed to a pod by cgroup", "no cgroup v2 hierarchy")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodedns-%d", os.Getpid())
	named := func(name, id string) nodePod {
		return nodePod{base: base, uid: fmt.Sprintf("%08x-1d3a-4b7e-9c21-0000%s", os.Getpid(), id), cid: strings.Repeat(id, 8), name: name}
	}
	app, cache, busy, quiet := named("app", "a1a1a1a1"), named("cache", "b2b2b2b2"), named("busy", "c3c3c3c3"), named("quiet", "d4d4d4d4")
	defer removeCgroups(base)
	pods := map[string]*runningPod{}
	for _, p := range []nodePod{app, cache, busy, quiet} {
		if err := p.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		defer p.rmdir()
	}
	for _, ip := range []string{nodeDNSUp, "::1"} {
		s, err := startDNSServer(ip, nodeDNSServe)
		if err != nil {
			broken("the resolver at "+ip, err)
			return
		}
		defer s.close()
	}
	for _, p := range []nodePod{app, cache, busy} {
		run, err := p.startPeer(nodeDNSPeer + p.name)
		if err == nil {
			defer run.stop()
			_, err = run.line() // it has begun
		}
		if err != nil {
			broken("the pod "+p.name, err)
			return
		}
		pods[p.name] = run
	}
	ask := func(pod string, n int, how, resolver, qtype, name string) bool {
		_, err := fmt.Fprintln(pods[pod].in, n, how, resolver, qtype, name)
		if err == nil {
			_, err = pods[pod].line()
		}
		if err != nil {
			broken(fmt.Sprintf("%s: %d %s to %s", pod, n, how, resolver), err)
		}
		return err == nil
	}

	open := func(what string) *node.Recorder {
		rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
		if err != nil {
			broken(what, err)
		}
		return rec
	}
	rec := open("start the recorder")
	if rec == nil {
		return
	}
	defer rec.Close()
	unshrink := bpf.ShrinkNodeDNSRingForSelftest()
	short := open("start the recorder with a small ring")
	unshrink()
	if short == nil {
		return
	}
	defer short.Close()

	arm := func(p nodePod, k pb.NodeDnsFailureKind) uint64 {
		id, err := rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_DNS_FAILURE, DnsFailure: k, Scope: &pb.NodeTrigger_PodUid{PodUid: p.uid},
			TtlSeconds: 600, MaxFires: 1, PreSeconds: proto.Uint32(60), PostSeconds: proto.Uint32(0),
		}})
		if err != nil {
			broken("arm the trigger", err)
		}
		return id
	}
	wants := map[uint64]string{
		arm(app, pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_NXDOMAIN):   "app nxdomain",
		arm(app, pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_TIMEOUT):    "app timeout",
		arm(cache, pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_SERVFAIL): "cache servfail",
		arm(busy, pb.NodeDnsFailureKind_NODE_DNS_FAILURE_KIND_ANY):       "busy any",
	}
	if len(wants) != 4 {
		return
	}

	nextInterval()
	from := time.Now()
	ok := true
	for _, a := range []struct {
		n                          int
		how, resolver, qtype, name string
	}{
		{20, "connected", nodeDNSUp, "A", "ok%d"},
		{3, "connected", nodeDNSUp, "A", "sf%d"},
		{1, "vector", nodeDNSUp, "A", "sf-vector%d"},
		{1, "exact", nodeDNSUp, "A", "sf-exact%d"},
		{1, "pieces", nodeDNSUp, "A", "sf-pieces%d"}, // an answer that cannot be read: no failure, and no timeout
		{4, "sendto", nodeDNSUp, "A", "nx%d"},
		{1, "peek", nodeDNSUp, "A", "nx-peek%d"},
		{2, "blind", nodeDNSUp, "A", "rf%d"},
		{1, "sendto", nodeDNSUp, "A", "ni%d"},
		{5, "mapped", nodeDNSUp, "AAAA", "sf-mapped%d"},
		{6, "sendto", "::1", "AAAA", "rf-six%d"},
		{3, "connected", nodeDNSNobody, "A", "ok-nobody%d"},
		{nodeDNSWalks, "walk", nodeDNSUp, "A", "ok-walk%d"},
		{4, "connected", nodeDNSCache, "A", "rf-cache%d"},
		{nodeDNSDrops, "drop", nodeDNSUp, "A", "dr%d"},
	} {
		ok = ok && ask("app", a.n, a.how, a.resolver, a.qtype, a.name)
	}
	dropped := time.Now()
	release := short.HoldDNSForSelftest()
	ok = ok && ask("busy", nodeDNSBurst, "burst", nodeDNSUp, "A", "ok-burst%d")
	release()
	if !ok {
		return
	}
	if err := (&dnsAsker{}).ask(9, "connected", nodeDNSUp, "A", "sf-host%d"); err != nil {
		broken("this process's own queries", err)
		return
	}
	sum := func(rec *node.Recorder, from, to time.Time, pods ...nodePod) *pb.SummarizeResponse {
		req := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to), Classes: []pb.NodeEventClass{pb.NodeEventClass_NODE_EVENT_CLASS_FAILURE}}
		for _, p := range pods {
			req.PodUids = append(req.PodUids, p.uid)
		}
		s, err := rec.Summarize(context.Background(), req)
		if err != nil {
			broken("a summary", err)
			return nil
		}
		for _, l := range s.Coverage[0].Losses {
			if l.SkippedRuns {
				inTheWay = fmt.Sprintf("the kernel skipped %d runs of the programs", l.Records)
			}
		}
		return s
	}
	const kind = pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE
	early := sum(rec, from, time.Now(), app)
	if early == nil {
		return
	}
	c := failCount(early.Workloads[0], kind)
	g.check(axis, "at once, the names that did not exist may be steps of a walk, and there is no count",
		c.Count == nil && c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNDECIDED && c.GetAtMost() >= c.GetAtLeast()+5,
		"UNDECIDED, 5 or more in doubt", failSay(c))

	time.Sleep(time.Until(dropped.Add(5500 * time.Millisecond)))
	to := time.Now()
	s := sum(rec, from, to, app, cache, busy, quiet)
	if s == nil {
		return
	}
	for i, w := range []struct {
		pod  string
		n    uint64
		rows string
	}{
		{"the pod's failures, by outcome and type", 33, "1×other_error NOTIMP A, 5×nxdomain A, 2×refused A, 6×refused AAAA, 9×servfail A, 5×servfail AAAA, 3×socket_error ECONNREFUSED A, 2×timeout A"},
		{"the cache's own, of its upstream", 4, "4×refused A"},
		{"the pod whose names exist", 0, ""},
		{"the pod that asked nothing", 0, ""},
	} {
		c := failCount(s.Workloads[i], kind)
		rows := failRows(c)
		g.check(axis, w.pod, failIs(s, c, w.n) && (sameRows(rows, w.rows) || c.Count == nil),
			fmt.Sprintf("%d: %s", w.n, w.rows), fmt.Sprintf("%s: %s", failSay(c), rows))
	}

	h, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), To: timestamppb.New(to), Kinds: []pb.NodeEventKind{kind}, PodUids: []string{app.uid, cache.uid}})
	if err != nil {
		broken("dump the failures", err)
		return
	}
	got := map[string]uint64{}
	for _, e := range events {
		d := e.GetDnsFailure()
		got[fmt.Sprintf("%s %s@%s", e.Owner.ContainerId[:2], strings.TrimSuffix(d.Name, "."+nodeDNSZone), d.Resolver)] += e.Counted.Count
	}
	missing := []string{}
	for _, w := range []string{"a1 sf-exact0@" + nodeDNSUp, "a1 sf-mapped4@" + nodeDNSUp, "a1 rf-six5@::1", "a1 ok-nobody2@" + nodeDNSNobody,
		"a1 rf-cache3@" + nodeDNSCache, "b2 rf-cache3@" + nodeDNSUp, "a1 dr1@" + nodeDNSUp, "a1 rf1@" + nodeDNSUp} {
		if got[w] != 1 {
			missing = append(missing, fmt.Sprintf("%s ×%d", w, got[w]))
		}
	}
	g.check(axis, "a dump names what was asked, of whom", len(missing) == 0 && (h.Complete || len(h.Losses) > 0), "each once, complete",
		fmt.Sprintf("%v, complete %v", missing, h.Complete))
	leaked := []string{}
	text := protojson.Format(s) + protojson.Format(early)
	for _, x := range []string{nodeDNSZone, "ok-walk", nodeDNSUp, nodeDNSCache, "::1"} {
		if strings.Contains(text, x) {
			leaked = append(leaked, x+" in the summary")
		}
	}
	for _, e := range events {
		text += protojson.Format(e)
	}
	for _, x := range []string{dnsMark4, dnsMark6} {
		if strings.Contains(text, x) {
			leaked = append(leaked, x)
		}
	}
	g.check(axis, "no name or resolver in the summary, and no answered address anywhere", len(leaked) == 0, "none", fmt.Sprint(leaked))

	fired := map[string]string{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
		d := f.Event.GetDnsFailure()
		fired[wants[f.TriggerId]] = d.GetOutcome()
		if f.Window != nil {
			fired[wants[f.TriggerId]] += " kept"
		}
		return nil
	})
	cancel()
	g.check(axis, "each trigger fires on its own pod's failure, and no other", fmt.Sprint(fired) == "map[app nxdomain:nxdomain kept app timeout:timeout kept]",
		"map[app nxdomain:nxdomain kept app timeout:timeout kept]", fmt.Sprint(fired))

	// The ring of one page.
	small := sum(short, from, to, busy)
	if small == nil {
		return
	}
	c = failCount(small.Workloads[0], kind)
	var lost uint64
	for _, l := range small.Coverage[0].Losses {
		if l.Kind == kind && !l.SkippedRuns {
			lost += l.Records
		}
	}
	g.check(axis, "a ring with no room: a loss that is counted, and no answer lost read as a timeout",
		c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST && c.GetAtLeast() == 0 && lost > 0, "LOST at least 0, some records",
		fmt.Sprintf("%s, %d records", failSay(c), lost))

	// Too many to follow.
	defer bpf.NodeDNSLimitForSelftest(nodeDNSLimited)()
	some := open("start the recorder with a low limit")
	if some == nil {
		return
	}
	defer some.Close()
	from = time.Now()
	if !ask("busy", nodeDNSFlood/2, "connected", nodeDNSUp, "A", "sf-flood%d") || !ask("busy", nodeDNSFlooded, "walk", nodeDNSUp, "A", "ok%d.nt") ||
		!ask("busy", nodeDNSFlood/2, "connected", nodeDNSUp, "A", "nx-more%d") {
		return
	}
	took := time.Since(from)
	time.Sleep(3500 * time.Millisecond)
	s = sum(some, from, time.Now(), busy)
	if s == nil {
		return
	}
	c = failCount(s.Workloads[0], kind)
	est := float64(c.GetEstimated())
	g.check(axis, "past the rate that is followed the count is an estimate, and says so",
		c.Count == nil && c.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SAMPLED && c.GetAtLeast() < nodeDNSFlood*3/4 && // a slow runner asks slower, and more are followed
			est > 0.6*nodeDNSFlood && est < 1.4*nodeDNSFlood,
		fmt.Sprintf("SAMPLED, about %d", nodeDNSFlood), fmt.Sprintf("%s, about %.0f, in %v", failSay(c), est, took.Round(time.Millisecond)))
	_, events, err = nodeDump(some, &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{kind}, PodUids: []string{busy.uid}})
	if err != nil {
		broken("dump the flood", err)
		return
	}
	walks, absent := uint64(0), uint64(0)
	for _, e := range events {
		switch d := e.GetDnsFailure(); {
		case !strings.HasSuffix(d.Name, nodeDNSZone):
			walks += e.Counted.Count
		case d.Outcome == "nxdomain":
			absent += e.Counted.GetEstimated()
		}
	}
	g.check(axis, "the names that did not exist are among them, though told 2s later", absent > 0.5*nodeDNSFlood/2 && absent < 1.5*nodeDNSFlood/2,
		fmt.Sprintf("about %d", nodeDNSFlood/2), strconv.FormatUint(absent, 10))
	// One a second may have its last step in the next.
	g.check(axis, "a walk is followed whole, or not at all", walks <= 3*uint64(took/time.Second+1), "no step read as a failure, but at a second's edge", strconv.FormatUint(walks, 10))
	return inTheWay
}

// sameRows compares rows whatever their order.
func sameRows(a, b string) bool {
	x, y := strings.Split(a, ", "), strings.Split(b, ", ")
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// startPeer starts this program in the pod, as the peer spec names.
func (p nodePod) startPeer(spec string) (*runningPod, error) {
	cg, err := os.Open(p.dir())
	if err != nil {
		return nil, err
	}
	defer cg.Close()
	cmd := peerCmd(spec)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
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
	return &runningPod{cmd: cmd, in: in, out: bufio.NewReader(out)}, nil
}

// runNodeDNS is a pod: a cache, or one that asks what each line it reads says.
func runNodeDNS(name string) {
	if name == "cache" {
		if err := runNodeDNSCache(); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
	}
	var a dnsAsker
	fmt.Println("ready")
	in := bufio.NewReader(os.Stdin)
	for {
		var n int
		var how, resolver, qtype, name string
		if _, err := fmt.Fscanln(in, &n, &how, &resolver, &qtype, &name); err != nil {
			os.Exit(0)
		}
		if err := a.ask(n, how, resolver, qtype, name); err != nil {
			fmt.Println("error:", err)
			continue
		}
		fmt.Println("done")
	}
}

// runNodeDNSCache asks upstream for each query, and hides a refusal behind a
// SERVFAIL, as a cache does.
func runNodeDNSCache() error {
	var up dnsAsker
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 53, Addr: netip.MustParseAddr(nodeDNSCache).As4()}); err != nil {
		return err
	}
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := unix.Recvfrom(fd, b, 0)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return
			}
			q := slices.Clone(b[:n])
			r, err := up.send("connected", nodeDNSUp, q)
			if err != nil {
				continue
			}
			if r[3]&0xf == 5 {
				r[3] = r[3]&^0xf | 2
			}
			_ = unix.Sendto(fd, r, 0, from)
		}
	}()
	return nil
}

// dnsAsker makes queries with the system calls themselves.
type dnsAsker struct {
	id   uint16
	held []int // sockets whose answers never come
}

func (a *dnsAsker) query(name, qtype string) []byte {
	a.id++
	q := binary.BigEndian.AppendUint16(nil, a.id)
	q = append(q, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(name, ".") {
		q = append(append(q, byte(len(l))), l...)
	}
	t := byte(1)
	if qtype == "AAAA" {
		t = 28
	}
	return append(q, 0, 0, t, 0, 1)
}

// ask makes n lookups of name, whose %d is each one's number. One with no dot in
// it is of the test's zone. A walk's forms differ right after the name.
func (a *dnsAsker) ask(n int, how, resolver, qtype, name string) (err error) {
	if how == "burst" {
		return a.burst(n, resolver, qtype, name)
	}
	quietThread(func() {
		for i := range n {
			form := strings.ReplaceAll(name, "%d", strconv.Itoa(i))
			if !strings.Contains(name, ".") {
				form += "." + nodeDNSZone
			}
			if how != "walk" {
				if _, err = a.send(how, resolver, a.query(form, qtype)); err != nil {
					return
				}
				continue
			}
			for _, domain := range []string{".app.svc.cluster.local", ".svc.cluster.local", ".cluster.local", ""} {
				if _, err = a.send("connected", resolver, a.query(form+domain, qtype)); err != nil {
					return
				}
			}
		}
	})
	return err
}

// burst makes n queries at once, and then reads their answers.
func (a *dnsAsker) burst(n int, resolver, qtype, name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20); err != nil {
		return err
	}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3}); err != nil {
		return err
	}
	if err := unix.Connect(fd, &unix.SockaddrInet4{Port: 53, Addr: netip.MustParseAddr(resolver).As4()}); err != nil {
		return err
	}
	var all [][]byte
	for i := range n {
		all = append(all, a.query(strings.ReplaceAll(name, "%d", strconv.Itoa(i))+"."+nodeDNSZone, qtype))
	}
	quietThread(func() {
		for _, q := range all {
			if _, err = unix.Write(fd, q); err != nil {
				return
			}
		}
		b := make([]byte, 512)
		for range all {
			if _, err = unix.Read(fd, b); err != nil {
				return
			}
		}
	})
	return err
}

// send makes one query, and reads its answer the way how says.
func (a *dnsAsker) send(how, resolver string, q []byte) (answer []byte, err error) {
	ip := netip.MustParseAddr(resolver)
	family := unix.AF_INET
	var to unix.Sockaddr = &unix.SockaddrInet4{Port: 53}
	if how == "mapped" || ip.Is6() {
		family, to = unix.AF_INET6, &unix.SockaddrInet6{Port: 53, Addr: ip.As16()}
	} else {
		to.(*unix.SockaddrInet4).Addr = ip.As4()
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if how == "drop" {
		a.held = append(a.held, fd)
		return nil, unix.Sendto(fd, q, 0, to)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 3}); err != nil {
		return nil, err
	}
	b := make([]byte, 512)
	n := 0
	switch how {
	case "sendto", "mapped", "blind", "peek":
		if err := unix.Sendto(fd, q, 0, to); err != nil {
			return nil, err
		}
		if how == "peek" {
			if _, _, err := unix.Recvfrom(fd, b, unix.MSG_PEEK); err != nil {
				return nil, err
			}
		}
		if how == "blind" {
			n, err = unix.Read(fd, b)
		} else {
			n, _, err = unix.Recvfrom(fd, b, 0)
		}
	default:
		if err := unix.Connect(fd, to); err != nil {
			return nil, err
		}
		if _, err := unix.Write(fd, q); err != nil {
			return nil, err
		}
		var v [][]byte
		switch how { // a failure's answer is as long as its query
		case "vector":
			v = [][]byte{b[:400], b[400:]}
		case "exact":
			v = [][]byte{b[:len(q)], b[len(q):]}
		case "pieces":
			v = [][]byte{b[:12], b[12:]}
		}
		if v != nil {
			n, err = unix.Readv(fd, v)
		} else {
			n, err = unix.Read(fd, b)
		}
		if resolver == nodeDNSNobody && errors.Is(err, unix.ECONNREFUSED) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the answer: %w", err)
	}
	if n < 12 || b[0] != q[0] || b[1] != q[1] {
		return nil, fmt.Errorf("%d bytes that are not the answer", n)
	}
	return b[:n], nil
}
