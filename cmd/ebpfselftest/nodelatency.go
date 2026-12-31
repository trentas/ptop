//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodelatency: what a workload talks to is slow (#235) ───
//
// Two pods over loopback, where the packets to one address are held for latDelay. Each has
// the same triggers. The database's servers are the dbclient case's, which think for as
// long as a request says.

const (
	nodeLatencyPeer = "nodelatency"
	latFar          = "127.0.0.51" // delayed
	latNear         = "127.0.0.52"
	latDelay        = 40 * time.Millisecond
	latOver         = 25  // ms, for a round trip
	latDBOver       = 100 // ms, for an answer
	latThink        = 200 * time.Millisecond
	latSettle       = 2 * time.Second // from the arming to the first reading with a timed look in it
)

// runNodeLatency is a pod. It does what each line says, and says "done":
//
//	ping <address>       from now on, a byte there and back every 50ms
//	listen <address>     answers each byte of who connects
//	ask <address> <n> <ms>   n requests to a database that takes so long for each
//	wait <address> <ms>  one, whose answer it does not wait for
//	flood <address>      from now on, as many messages to itself as two threads can send
func runNodeLatency() {
	fmt.Println("ready")
	dbs := map[string]*dbSock{}
	db := func(addr string) (*dbSock, error) {
		if s := dbs[addr]; s != nil {
			return s, nil
		}
		s, err := dbDial(addr)
		if err == nil {
			if err = s.send(pgStartup()); err == nil {
				err = s.take(9)
			}
			dbs[addr] = s
		}
		return s, err
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var addr string
		var n, ms int
		var err error
		if k, _ := fmt.Sscanf(in.Text(), "ping %s", &addr); k == 1 {
			var c net.Conn
			if c, err = net.Dial("tcp4", addr); err == nil {
				go func() {
					for b := make([]byte, 1); ; time.Sleep(50 * time.Millisecond) {
						if _, err := c.Write(b); err != nil {
							return
						}
						if _, err := io.ReadFull(c, b); err != nil {
							return
						}
					}
				}()
			}
		} else if k, _ := fmt.Sscanf(in.Text(), "listen %s", &addr); k == 1 {
			var l net.Listener
			if l, err = net.Listen("tcp4", addr); err == nil {
				go echo(l)
			}
		} else if k, _ := fmt.Sscanf(in.Text(), "ask %s %d %d", &addr, &n, &ms); k == 3 {
			var s *dbSock
			s, err = db(addr)
			for ; n > 0 && err == nil; n-- {
				_, err = s.ask(time.Duration(ms)*time.Millisecond, 0, 64)
			}
		} else if k, _ := fmt.Sscanf(in.Text(), "wait %s %d", &addr, &ms); k == 2 {
			var s *dbSock
			if s, err = db(addr); err == nil {
				err = s.send(dbAsk('Q', time.Duration(ms)*time.Millisecond, 64))
			}
		} else if k, _ := fmt.Sscanf(in.Text(), "flood %s", &addr); k == 1 {
			for range 2 {
				err = errors.Join(err, floodSelf(addr))
			}
		} else {
			err = errors.New("no such line")
		}
		if err != nil {
			fmt.Println("error:", err)
			continue
		}
		fmt.Println("done")
	}
}

// floodSelf has both ends of a connection in one thread, so that nothing in it waits.
func floodSelf(addr string) error {
	l, err := net.Listen("tcp4", addr+":0")
	if err != nil {
		return err
	}
	defer l.Close()
	c, err := dbDial(l.Addr().String())
	if err != nil {
		return err
	}
	a, err := l.Accept()
	if err != nil {
		return err
	}
	f, err := a.(*net.TCPConn).File()
	if err != nil {
		return err
	}
	s := &dbSock{fd: int(f.Fd())} // blocking, from here on
	go func() {
		defer f.Close()
		for b := make([]byte, 16); c.send(b) == nil && s.take(16) == nil && s.send(b) == nil && c.take(16) == nil; {
		}
	}()
	return nil
}

func echo(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
	}
}

func checkNodeLatency(g *grader, _ int) {
	const axis, what = "nodelatency", "a trigger on what a pod talks to being slow"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, what, "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	var open []net.Listener
	defer func() {
		for _, l := range open {
			_ = l.Close()
		}
	}()
	serve := func(addr string, each func(*net.TCPConn)) (string, error) {
		l, err := net.Listen("tcp4", addr+":0")
		if err != nil {
			return "", err
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go each(c.(*net.TCPConn))
			}
		}()
		open = append(open, l)
		return l.Addr().String(), nil
	}
	back := func(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() }
	postgres := func(c *net.TCPConn) { serveDB(c, "postgres") }
	far, err1 := serve(latFar, back)
	near, err2 := serve(latNear, back)
	fastDB, err3 := serve(latNear, postgres)
	slowDB, err4 := serve(latNear, postgres)
	stuckDB, err5 := serve(latNear, postgres)
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		broken("the peers", err)
		return
	}

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodelatency-%d", os.Getpid())
	defer removeCgroups(base)
	const one, other = 0, 1
	var pods [2]nodePod
	var run [2]*runningPod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4b10-8c4e-1a7e0000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("02351a%02d", i), 8)}
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		defer pods[i].rmdir()
		var err error
		if run[i], err = pods[i].startPeer(nodeLatencyPeer); err == nil {
			defer run[i].stop()
			_, err = run[i].line()
		}
		if err != nil {
			broken("a pod", err)
			return
		}
	}
	do := func(pod int, format string, args ...any) bool {
		line := fmt.Sprintf(format, args...)
		_, err := fmt.Fprintln(run[pod].in, line)
		said, err1 := run[pod].line()
		if err = errors.Join(err, err1); err == nil && said != "done" {
			err = errors.New(said)
		}
		if err != nil {
			broken(line, err)
		}
		return err == nil
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	arm := func(pod int, axis pb.NodeLatencyAxis, ms uint32, enable bool) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_LATENCY_ABOVE, LatencyAxis: axis, LatencyMs: ms, EnableCollectors: enable,
			Scope: &pb.NodeTrigger_PodUid{PodUid: pods[pod].uid}, TtlSeconds: 120, MaxFires: 20, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
		}})
	}
	const rtt, db = pb.NodeLatencyAxis_NODE_LATENCY_AXIS_PEER_RTT, pb.NodeLatencyAxis_NODE_LATENCY_AXIS_DB_CLIENT
	_, err = arm(one, db, latDBOver, false)
	var no *node.Refusal
	g.check(axis, "db_client is not turned on without being asked", errors.As(err, &no) && no.Reason == "COLLECTOR_OFF", "COLLECTOR_OFF", fmt.Sprint(err))
	of := map[uint64]int{}
	var trips uint64 // the first pod's trigger on its peers' round trip
	for pod := range pods {
		a, err := arm(pod, rtt, latOver, false)
		b, err1 := arm(pod, db, latDBOver, true)
		if err = errors.Join(err, err1); err != nil {
			broken("arm", err)
			return
		}
		of[a], of[b] = pod, pod
		if pod == one {
			trips = a
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fires := make(chan *pb.NodeTriggerFire, 100)
	go func() {
		_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
			if !f.Ready {
				fires <- f
			}
			return nil
		})
	}()
	strangers := 0
	// next is what fires in the time given: the first, or anything that should not.
	next := func(within time.Duration) *pb.NodeLatency {
		for end := time.After(within); ; {
			select {
			case f := <-fires:
				if of[f.TriggerId] != one {
					strangers++
					continue
				}
				if o := f.Event.Owner; o.PodUid != pods[one].uid {
					broken("whose it is", fmt.Errorf("%v", o))
				}
				return f.Event.GetLatency()
			case <-end:
				return nil
			}
		}
	}
	ms := func(l *pb.NodeLatency) float64 { return float64(l.GetLatencyNs()) / 1e6 }
	say := func(l *pb.NodeLatency) string {
		if l == nil {
			return "none"
		}
		return fmt.Sprintf("%v %s port %d: %.1fms, waiting %v, %d exchanges, %d connections", l.Axis, l.Peer, l.LocalPort, ms(l), l.Waiting, l.Exchanges, l.Connections)
	}

	// ── the round trip ──
	if !do(one, "ping %s", far) || !do(one, "ping %s", near) || !do(other, "ping %s", near) {
		return
	}
	quiet := next(2500 * time.Millisecond)
	g.check(axis, "every peer is near: nothing fires", quiet == nil, "none", say(quiet))
	undo, err := delayLo(latFar, latDelay)
	if err != nil {
		g.skip(axis, what, "no packet can be delayed here: "+err.Error())
	} else {
		defer func() { undo() }()
		isFar := func(l *pb.NodeLatency) bool {
			return l != nil && l.Axis == rtt && l.Peer == far && l.LocalPort == 0 && ms(l) >= latOver && ms(l) < 2*float64(latDelay.Milliseconds()) && l.Connections == 1
		}
		want := fmt.Sprintf("%s, from %d to %dms", far, latOver, 2*latDelay.Milliseconds())
		l := next(15 * time.Second)
		g.check(axis, "the peer that got far", isFar(l), want, say(l))
		l = next(2500 * time.Millisecond)
		g.check(axis, "  once, while it stays so", l == nil, "none", say(l))
		undo()
		isNear := false
		for end := time.Now().Add(20 * time.Second); !isNear && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			for _, t := range rec.ListTriggers().Triggers {
				if h := t.LatencyScan.GetHighest(); t.TriggerId == trips && h != nil {
					isNear = ms(h) < latOver
				}
			}
		}
		g.check(axis, "  until it is near, which the trigger's last look says", isNear, "every peer under 25ms", fmt.Sprint(isNear))
		if undo, err = delayLo(latFar, latDelay); err != nil {
			undo = func() {}
			broken("the delay again", err)
			return
		}
		l = next(15 * time.Second)
		g.check(axis, "  and again, once it had been near", isFar(l), want, say(l))

		at := latNear + ":18235"
		if !do(one, "listen %s", at) {
			return
		}
		from := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(latFar)}}
		c, err := from.Dial("tcp4", at)
		if err != nil {
			broken("the pod's client", err)
			return
		}
		defer c.Close()
		go func() {
			for b := make([]byte, 1); ; time.Sleep(50 * time.Millisecond) {
				if _, err := c.Write(b); err != nil {
					return
				}
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
			}
		}()
		l = next(15 * time.Second)
		g.check(axis, "a client of the pod's that is far, by its address and the pod's port", l != nil && l.Peer == latFar && l.LocalPort == 18235 && ms(l) >= latOver, latFar+" port 18235", say(l))
	}

	// ── the databases ──
	if !do(one, "ask %s 200 1", fastDB) || !do(other, "ask %s 200 1", fastDB) {
		return
	}
	quiet = next(2500 * time.Millisecond)
	g.check(axis, "a database that answers at once: nothing fires", quiet == nil, "none", say(quiet))
	if !do(one, "ask %s 8 %d", slowDB, latThink.Milliseconds()) {
		return
	}
	// A look can fall in one of its answers, and see that one waited for.
	l := next(15 * time.Second)
	think := float64(latThink.Milliseconds())
	mean := think * float64(max(l.GetExchanges(), 1)-1) / float64(max(l.GetExchanges(), 1)) // the login is one, answered at once
	g.check(axis, "one that takes 200ms to answer", l != nil && l.Axis == db && l.Peer == slowDB && l.Database == "postgresql" &&
		(l.Waiting && ms(l) < think*1.2 || !l.Waiting && l.Exchanges >= 5 && ms(l) > mean*0.98 && ms(l) < mean*1.05),
		fmt.Sprintf("%s, %.0fms on average with the login, or less of one that is waited for", slowDB, mean), say(l))
	if !do(one, "wait %s 9000", stuckDB) {
		return
	}
	l = next(15 * time.Second)
	g.check(axis, "one that has not answered, while it is waited for", l != nil && l.Axis == db && l.Peer == stuckDB && l.Waiting && l.Connections == 1 && ms(l) >= latDBOver && ms(l) < 9000,
		stuckDB+", waiting", say(l))
	left := next(2 * time.Second)
	g.check(axis, "and nothing else, of either pod", left == nil && strangers == 0, "none, 0 of the other pod", fmt.Sprintf("%s, %d", say(left), strangers))

	// ── what the database's programs cost ──
	_ = rec.Close()
	if !do(one, "flood %s", latNear) {
		return
	}
	// How fast the flood is, and so what its programs cost, is the machine's: it is measured
	// first, with a budget nothing reaches, and the budget is set between the two.
	var mu sync.Mutex
	var read []float64
	options := func(pct float64) node.Options {
		return node.Options{Watch: bpf.NodeOptions{Failures: true}, Budget: node.Budget{MaxCPUPct: pct, MaxMemoryBytes: 4 << 30, Reading: func(pct float64, _ int) {
			mu.Lock()
			read = append(read, pct)
			mu.Unlock()
		}}}
	}
	cost := func(of time.Duration) float64 {
		time.Sleep(latSettle)
		mu.Lock()
		read = nil
		mu.Unlock()
		time.Sleep(of)
		mu.Lock()
		defer mu.Unlock()
		sum := 0.0
		for _, pct := range read {
			sum += pct
		}
		return sum / float64(max(len(read), 1))
	}
	if rec, err = node.Start(options(1e6)); err != nil {
		broken("start a recorder to measure", err)
		return
	}
	without := cost(5 * time.Second)
	if _, err := arm(one, db, latDBOver, true); err != nil {
		broken("arm to measure", err)
		return
	}
	with := cost(5 * time.Second)
	_ = rec.Close()
	budget := without + (with-without)/4
	if with < without*1.5 {
		broken("a flood whose programs cost more than the events", fmt.Errorf("%.2f%% of a core without the trigger and %.2f%% with it", without, with))
		return
	}
	if rec, err = node.Start(options(budget)); err != nil {
		broken("start a recorder with a budget", err)
		return
	}
	defer rec.Close()
	if _, err := arm(one, db, latDBOver, true); err != nil {
		broken("arm under a budget", err)
		return
	}
	off := &pb.NodeTriggerStatus{}
	waitUntil(40*time.Second, func() bool {
		off = rec.ListTriggers().Triggers[0]
		return off.NotWatched != 0
	})
	b := rec.Budget()
	time.Sleep(nodeHardReadings * time.Second) // what else would go with it
	h, _, err := nodeDump(rec, &pb.DumpRequest{})
	if err != nil {
		broken("the dump", err)
		return
	}
	shed := pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SHED
	g.check(axis, "a database trigger that costs more than the budget goes, and none of the events do", off.NotWatched == shed && len(h.Sheds) == 0,
		fmt.Sprintf("%v, 0 sheds", shed), fmt.Sprintf("%v %q, %d sheds (%.1f%% of a core without it and %.1f%% with it, a budget of %.1f%%; then its programs %.1f%% and ptop %.1f%%)", off.NotWatched, off.NotWatchedDetail, len(h.Sheds), without, with, budget, b.GetProgramsCpuPct(), b.GetPtopCpuPct()))
}
