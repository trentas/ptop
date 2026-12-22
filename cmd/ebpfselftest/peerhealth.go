//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── peerhealth: each peer's connections, counted in the kernel (#229) ─────
//
// A dependency that got slow, or a client pool that stopped reusing its
// connections, shows as a change in a peer's round trip or in its churn. The
// case plants both against peers in another process, and grades the report
// of a --for window:
//
//   - 127.0.0.4, behind a netem delay of peerDelay on lo, so its round trip
//     is the delay: a keep-alive connection held open past the window, making
//     a request every 150ms, and peerShortToDelayed connections of one
//     request each. The handshakes and every round trip sampled must read the
//     delay, and the held connection's row carries it.
//   - 127.0.0.5: peerShort connections of one request each, the request
//     written in two sends. Each is one request, 200 bytes, a short life.
//   - 127.0.0.6: one keep-alive connection carrying as many requests, closed
//     after peerKeepLife. One connection, 100 requests, the life the target's
//     own clock measured.
//   - 127.0.0.9: a connection open before the capture, nobody saw it opened.
//     A request on it is a round trip sampled, in a record of unknown origin.
//   - Callers: peerAccepts connections the target accepts in the capture from
//     127.0.0.7, and one from 127.0.0.8 it accepted before. Neither is a
//     peer: the first are counted on the listener's port, the second is told
//     apart only by the listener, which the collector seeds. The second is
//     closed in the window: by its CLOSE the kernel has released the port, so
//     the listener is found by the connection's key, not the socket's. Last,
//     one from 127.0.0.10 on a listener opened under the probe, which the
//     target answers after closing that listener, so only the accept the
//     kernel saw tells it apart.
//
// The opens and closes are planted after the window's first reading, so each
// record's counts are exact.

const (
	peerDelay          = 20 * time.Millisecond
	peerShort          = 100
	peerShortToDelayed = 5
	peerAccepts        = 10
	peerKeepLife       = 3 * time.Second // its life's bucket is [2.1s, 4.2s)
	peerReq            = 100             // bytes in a request and in its reply
	peerServeSpec      = "peerhealth-serve:"
	peerCallSpec       = "peerhealth-call:"
	peerEchoSpec       = "peerhealth-echo:"
)

// runPeerHealthPeer runs the case's peers in their own process.
func runPeerHealthPeer(spec string) {
	switch {
	case strings.HasPrefix(spec, peerServeSpec):
		// A server answering each request of peerReq bytes with as many.
		ln, err := net.Listen("tcp4", strings.TrimPrefix(spec, peerServeSpec)+":0")
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, peerReq)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			}(c)
		}
	case strings.HasPrefix(spec, peerCallSpec):
		// <src>,<dst>,<n>: n callers from src, one at a time, each one
		// request.
		f := strings.Split(strings.TrimPrefix(spec, peerCallSpec), ",")
		n, _ := strconv.Atoi(f[2])
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(f[0])}}
		for range n {
			c, err := d.Dial("tcp4", f[1])
			if err != nil {
				os.Exit(1)
			}
			if _, err := c.Write(make([]byte, peerReq)); err != nil {
				os.Exit(1)
			}
			if _, err := io.ReadFull(c, make([]byte, peerReq)); err != nil {
				os.Exit(1)
			}
			_ = c.Close()
		}
		os.Exit(0)
	case strings.HasPrefix(spec, peerEchoSpec):
		// <src>,<dst>: one caller from src, echoing until EOF.
		f := strings.Split(strings.TrimPrefix(spec, peerEchoSpec), ",")
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(f[0])}}
		c, err := d.Dial("tcp4", f[1])
		if err != nil {
			os.Exit(1)
		}
		_, _ = io.Copy(c, c)
		os.Exit(0)
	}
}

// delayLo puts a netem delay on lo for the packets to dst, and returns its
// undo. lo carries no qdisc of its own (noqueue), and one there is refused
// rather than replaced.
func delayLo(dst string, d time.Duration) (func(), error) {
	out, err := exec.Command("tc", "qdisc", "show", "dev", "lo").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("tc qdisc show dev lo: %v: %s", err, out)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(out)), "qdisc noqueue") {
		return nil, fmt.Errorf("lo has a qdisc of its own, which the case would replace: %s", strings.TrimSpace(string(out)))
	}
	undo := func() { _ = exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run() }
	priomap := strings.Fields(strings.Repeat("0 ", 16))
	for _, args := range [][]string{
		append([]string{"qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3", "priomap"}, priomap...),
		{"qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:", "netem", "delay", fmt.Sprintf("%dms", d.Milliseconds())},
		{"filter", "add", "dev", "lo", "parent", "1:0", "protocol", "ip", "prio", "1", "u32", "match", "ip", "dst", dst + "/32", "flowid", "1:3"},
	} {
		if out, err := exec.Command("tc", args...).CombinedOutput(); err != nil {
			undo()
			return nil, fmt.Errorf("tc %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return undo, nil
}

// request makes one request on c: peerReq bytes in two sends, then the reply.
func request(c net.Conn) error {
	half := make([]byte, peerReq/2)
	if _, err := c.Write(half); err != nil {
		return err
	}
	if _, err := c.Write(half); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, peerReq))
	return err
}

// timeBucket is the kernel's bucket for a duration: [2^i, 2^(i+1)) µs.
func timeBucket(d time.Duration) int {
	us := uint64(d.Microseconds())
	if us == 0 {
		return 0
	}
	return min(bits.Len64(us)-1, collector.PeerHealthBuckets-1)
}

func checkPeerHealth(g *grader, pid int) {
	const window = 8 * time.Second
	const conn, unk = pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED

	undo, err := delayLo("127.0.0.4", peerDelay)
	if err != nil {
		g.broken("peerhealth", "a netem delay on lo, the round trip's only plant", err)
		return
	}
	defer undo()

	addrs := map[string]string{}
	for _, ip := range []string{"127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.9"} {
		port, stop, err := startServingPeer(peerServeSpec + ip)
		if err != nil {
			g.broken("peerhealth", "peer on "+ip, err)
			return
		}
		defer stop()
		addrs[ip] = fmt.Sprintf("%s:%d", ip, port)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		g.broken("peerhealth", "listen", err)
		return
	}
	defer ln.Close()
	lport := uint32(ln.Addr().(*net.TCPAddr).Port)

	var procs []*exec.Cmd
	defer func() {
		for _, c := range procs {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	}()

	// Before the capture: a connection the target opened, and a caller.
	pre, err := net.Dial("tcp4", addrs["127.0.0.9"])
	if err != nil {
		g.broken("peerhealth", "connect before the capture", err)
		return
	}
	defer pre.Close()
	echo := peerCmd(peerEchoSpec + "127.0.0.8," + ln.Addr().String())
	if err := echo.Start(); err != nil {
		g.broken("peerhealth", "caller before the capture", err)
		return
	}
	procs = append(procs, echo)
	preCaller, err := ln.Accept()
	if err != nil {
		g.broken("peerhealth", "accept before the capture", err)
		return
	}
	defer preCaller.Close()

	since := lastProgramID()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{
		PID:     pid,
		Disable: onlySubsystems(collector.SubsystemNetwork),
		ListCap: report.CollectorListCap,
	})
	defer feed.Stop()
	// The last caller's listener, which the program sees listen() and close.
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		g.broken("peerhealth", "listen", err)
		return
	}
	defer ln2.Close()

	var (
		opened       atomic.Bool
		once         sync.Once
		firstReading = make(chan struct{})
	)
	h := feed.Bus.AddHandler(func(v any) {
		if _, ok := v.(collector.NetThroughputSample); ok && opened.Load() {
			once.Do(func() { close(firstReading) })
		}
	})
	defer feed.Bus.RemoveHandler(h)

	started := make(chan struct{})
	res := make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, serve.TargetPID(pid), feed, nil, serve.CaptureOptions{
			For: window, TopN: report.MaxTopN, ListCap: report.CollectorListCap, Started: started,
		})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		g.broken("peerhealth", "open the window", x.err)
		return
	case <-time.After(10 * time.Second):
		g.broken("peerhealth", "open the window", errors.New("still not open after 10s"))
		return
	}
	windowOpen := time.Now()
	opened.Store(true)
	select {
	case <-firstReading:
	case <-time.After(3 * time.Second):
		g.broken("peerhealth", "the window's first reading", errors.New("no throughput sample within 3s of the window opening"))
		return
	}
	// The kernel's own count of the state program's skipped runs, around the
	// plants: inside the window, so the probe's must hold every one.
	misses0, err := recursionMisses(since, "handle_inet_set_state")
	if err != nil {
		g.broken("peerhealth", "the state program's skipped runs", err)
		return
	}

	// The plants, at once.
	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		plantErr error
		keepLife time.Duration
	)
	fail := func(err error) {
		errMu.Lock()
		plantErr = errors.Join(plantErr, err)
		errMu.Unlock()
	}
	run := func(f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil {
				fail(err)
			}
		}()
	}
	oneEach := func(addr string, n int) func() error {
		return func() error {
			for range n {
				c, err := net.Dial("tcp4", addr)
				if err != nil {
					return err
				}
				err = request(c)
				_ = c.Close()
				if err != nil {
					return err
				}
			}
			return nil
		}
	}

	held, err := net.Dial("tcp4", addrs["127.0.0.4"])
	if err != nil {
		g.broken("peerhealth", "the held connection", err)
		return
	}
	defer held.Close()
	stopHeld := make(chan struct{})
	var heldReqs atomic.Int64
	heldDone := make(chan error, 1)
	go func() {
		for {
			if err := request(held); err != nil {
				heldDone <- err
				return
			}
			heldReqs.Add(1)
			select {
			case <-stopHeld:
				heldDone <- nil
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()
	run(oneEach(addrs["127.0.0.4"], peerShortToDelayed))
	run(oneEach(addrs["127.0.0.5"], peerShort))
	run(func() error {
		c, err := net.Dial("tcp4", addrs["127.0.0.6"])
		if err != nil {
			return err
		}
		start := time.Now()
		gap := peerKeepLife / peerShort
		for i := range peerShort {
			if err := request(c); err != nil {
				_ = c.Close()
				return err
			}
			time.Sleep(time.Until(start.Add(time.Duration(i+1) * gap)))
		}
		keepLife = time.Since(start)
		return c.Close()
	})
	run(func() error { return request(pre) })
	run(func() error {
		// The caller from before the capture echoes what it is sent.
		if _, err := preCaller.Write(make([]byte, peerReq)); err != nil {
			return err
		}
		if _, err := io.ReadFull(preCaller, make([]byte, peerReq)); err != nil {
			return err
		}
		return preCaller.Close()
	})
	run(func() error {
		call := peerCmd(fmt.Sprintf("%s127.0.0.7,%s,%d", peerCallSpec, ln.Addr(), peerAccepts))
		if err := call.Start(); err != nil {
			return err
		}
		for range peerAccepts {
			c, err := ln.Accept()
			if err != nil {
				return err
			}
			if _, err := io.ReadFull(c, make([]byte, peerReq)); err != nil {
				return err
			}
			if _, err := c.Write(make([]byte, peerReq)); err != nil {
				return err
			}
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
		return call.Wait()
	})
	wg.Wait()
	if plantErr != nil {
		g.broken("peerhealth", "plant the connections", plantErr)
		return
	}
	// A caller whose listener is gone by its first byte.
	late := peerCmd(peerEchoSpec + "127.0.0.10," + ln2.Addr().String())
	if err := late.Start(); err != nil {
		g.broken("peerhealth", "the last caller", err)
		return
	}
	procs = append(procs, late)
	lateCaller, err := ln2.Accept()
	if err != nil {
		g.broken("peerhealth", "the last caller", err)
		return
	}
	defer lateCaller.Close()
	_ = ln2.Close()
	time.Sleep(50 * time.Millisecond)
	if _, err := lateCaller.Write(make([]byte, peerReq)); err != nil {
		g.broken("peerhealth", "the last caller", err)
		return
	}
	if _, err := io.ReadFull(lateCaller, make([]byte, peerReq)); err != nil {
		g.broken("peerhealth", "the last caller", err)
		return
	}
	planted := time.Since(windowOpen)
	misses1, err := recursionMisses(since, "handle_inet_set_state")
	if err != nil {
		g.broken("peerhealth", "the state program's skipped runs", err)
		return
	}
	kernelSkips := misses1["handle_inet_set_state"] - misses0["handle_inet_set_state"]
	if planted > window-1500*time.Millisecond {
		g.broken("peerhealth", "plant the connections", fmt.Errorf("the plants took %v of an %v window", planted.Round(time.Millisecond), window))
		return
	}

	var x captureResult
	select {
	case x = <-res:
	case <-time.After(window + 10*time.Second):
		g.broken("peerhealth", "close the window", errors.New("Capture did not return"))
		return
	}
	close(stopHeld)
	if err := <-heldDone; err != nil {
		g.broken("peerhealth", "the held connection's requests", err)
		return
	}
	if x.err != nil {
		g.broken("peerhealth", "close the window", x.err)
		return
	}
	nr := x.r.GetNetwork()

	// A transition the kernel skipped is an open, a close or an accept not
	// counted (#236): every count is exact, or short by no more than the runs
	// the probe says were skipped.
	skipped := nr.GetSkippedRuns()["sock:inet_sock_set_state"]
	upTo := func(got, want uint64) bool { return got <= want && got+skipped >= want }
	short := func(want string) string {
		if skipped == 0 {
			return want
		}
		return fmt.Sprintf("%s, short by no more than the %d runs the kernel skipped", want, skipped)
	}

	// The plant itself: the delayed peer's round trip, as the target's own
	// socket reads it.
	var heldRTT time.Duration
	if raw, err := held.(*net.TCPConn).SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			if info, err := unix.GetsockoptTCPInfo(int(fd), syscall.IPPROTO_TCP, unix.TCP_INFO); err == nil {
				heldRTT = time.Duration(info.Rtt) * time.Microsecond
			}
		})
	}
	g.check("peerhealth", "the planted delay: 127.0.0.4's round trip, by the target's own socket",
		heldRTT >= peerDelay, fmt.Sprintf(">= %v", peerDelay), heldRTT.String())

	recs := map[string]*pb.PeerHealthReport{}
	var others []string
	for _, r := range nr.GetPeerHealth() {
		recs[r.GetPeer()+" "+r.GetOrigin().String()] = r
		switch r.GetPeer() {
		case "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.9":
		default:
			others = append(others, r.GetPeer()+" "+r.GetOrigin().String())
		}
	}
	rec := func(peer string, origin pb.ConnOrigin) *pb.PeerHealthReport {
		r := recs[peer+" "+origin.String()]
		g.check("peerhealth", peer+": a record, "+origin.String(), r != nil, "present", fmt.Sprint(len(recs), " records: ", keys(recs)))
		return r
	}
	sum := func(b []uint64, from, to int) (n uint64) {
		for i := from; i < to && i < len(b); i++ {
			n += b[i]
		}
		return n
	}
	ms := func(lo, hi time.Duration) func(float64) bool {
		return func(v float64) bool { return v >= float64(lo)/1e6 && v <= float64(hi)/1e6 }
	}
	inDelay := ms(peerDelay*95/100, peerDelay+15*time.Millisecond)
	delayB := timeBucket(peerDelay * 95 / 100)

	if r := rec("127.0.0.4", conn); r != nil {
		const want = 1 + peerShortToDelayed
		g.check("peerhealth", "127.0.0.4: connections opened and closed", upTo(r.GetOpened(), want) && upTo(r.GetClosed(), peerShortToDelayed),
			short(fmt.Sprintf("%d opened, %d closed", want, peerShortToDelayed)), fmt.Sprintf("%d, %d", r.GetOpened(), r.GetClosed()))
		g.check("peerhealth", "127.0.0.4: the handshake is the delay", r.ConnectMeanMs != nil && inDelay(r.GetConnectMeanMs()) &&
			sum(r.GetConnect(), delayB, collector.PeerHealthBuckets) == r.GetOpened(),
			fmt.Sprintf("mean %v to %v, every one from bucket %d", peerDelay*95/100, peerDelay+15*time.Millisecond, delayB),
			fmt.Sprintf("mean %.2fms, %d of %d from bucket %d", r.GetConnectMeanMs(), sum(r.GetConnect(), delayB, collector.PeerHealthBuckets), r.GetOpened(), delayB))
		minSamples := uint64(heldReqs.Load()/2 + 2*peerShortToDelayed)
		g.check("peerhealth", "127.0.0.4: every round trip sampled is the delay", r.GetRttSamples() >= minSamples && r.RttMeanMs != nil &&
			inDelay(r.GetRttMeanMs()) && sum(r.GetRtt(), delayB, collector.PeerHealthBuckets) == r.GetRttSamples(),
			fmt.Sprintf(">= %d samples, mean %v to %v, all from bucket %d", minSamples, peerDelay*95/100, peerDelay+15*time.Millisecond, delayB),
			fmt.Sprintf("%d samples, mean %.2fms, %d from bucket %d", r.GetRttSamples(), r.GetRttMeanMs(), sum(r.GetRtt(), delayB, collector.PeerHealthBuckets), delayB))
	}
	var heldRow *pb.NetConn
	for _, c := range nr.GetConns() {
		if c.GetLocal() == held.LocalAddr().String() && c.GetRemote() == held.RemoteAddr().String() {
			heldRow = c
		}
	}
	g.check("peerhealth", "the held connection's row carries the round trip", heldRow != nil && heldRow.SrttMs != nil && inDelay(heldRow.GetSrttMs()),
		fmt.Sprintf("%v to %v", peerDelay*95/100, peerDelay+15*time.Millisecond), fmt.Sprintf("%v", heldRow))

	if r := rec("127.0.0.5", conn); r != nil {
		closed := r.GetClosed()
		g.check("peerhealth", "127.0.0.5: a connection per request", upTo(r.GetOpened(), peerShort) && upTo(closed, peerShort),
			short(fmt.Sprintf("%d opened, %d closed", peerShort, peerShort)), fmt.Sprintf("%d, %d", r.GetOpened(), closed))
		g.check("peerhealth", "127.0.0.5: one request each, two sends a burst", r.GetRequests()[1] == closed && upTo(closed, peerShort),
			fmt.Sprintf("every one closed in bucket 1"), fmt.Sprintf("%d of %d: %v", r.GetRequests()[1], closed, r.GetRequests()[:4]))
		g.check("peerhealth", "127.0.0.5: 200 bytes each", r.GetBytes()[8] == closed && upTo(closed, peerShort),
			"every one closed in bucket 8 [128, 256)", fmt.Sprintf("%d of %d: %v", r.GetBytes()[8], closed, r.GetBytes()[6:10]))
		g.check("peerhealth", "127.0.0.5: short lives", sum(r.GetLifetime(), 0, 20) == closed && upTo(closed, peerShort),
			"every one closed under 1.05s, a third of 127.0.0.6's", fmt.Sprintf("%d of %d: %v", sum(r.GetLifetime(), 0, 18), closed, r.GetLifetime()))
		g.check("peerhealth", "127.0.0.5: the churn", r.GetOpenedPerS() > 0, "> 0/s", fmt.Sprintf("%.1f/s", r.GetOpenedPerS()))
	}
	if r := rec("127.0.0.6", conn); r != nil {
		lb := timeBucket(keepLife)
		g.check("peerhealth", "127.0.0.6: one connection", upTo(r.GetOpened(), 1) && upTo(r.GetClosed(), 1), short("1 opened, 1 closed"),
			fmt.Sprintf("%d, %d", r.GetOpened(), r.GetClosed()))
		g.check("peerhealth", "127.0.0.6: its requests", r.GetRequests()[7] == r.GetClosed(),
			fmt.Sprintf("1 in bucket 7 [64, 128), for %d", peerShort), fmt.Sprint(r.GetRequests()[:10]))
		g.check("peerhealth", "127.0.0.6: its bytes", r.GetBytes()[15] == r.GetClosed(),
			"1 in bucket 15 [16384, 32768), for 20000", fmt.Sprint(r.GetBytes()[12:18]))
		g.check("peerhealth", "127.0.0.6: its life, by the target's clock", r.GetLifetime()[lb] == r.GetClosed(),
			fmt.Sprintf("1 in bucket %d (%v)", lb, keepLife.Round(time.Millisecond)), fmt.Sprint(r.GetLifetime()[18:24]))
	}
	if r := rec("127.0.0.9", unk); r != nil {
		g.check("peerhealth", "127.0.0.9, open before the capture: round trips only", r.GetRttSamples() >= 1 && r.GetOpened() == 0 && r.GetClosed() == 0,
			">= 1 sample, nothing opened or closed", fmt.Sprintf("%d samples, %d opened, %d closed", r.GetRttSamples(), r.GetOpened(), r.GetClosed()))
	}
	_, connected9 := recs["127.0.0.9 "+conn.String()]
	g.check("peerhealth", "127.0.0.9: no open seen, so not connected", !connected9, "no CONNECTED record", fmt.Sprint(keys(recs)))
	for _, c := range []struct{ ip, how string }{
		{"127.0.0.7", "accepted in the capture"},
		{"127.0.0.8", "accepted before it and closed in it, told by the listener"},
		{"127.0.0.10", "its listener closed, told by the accept"},
	} {
		var got []string
		for _, o := range others {
			if strings.HasPrefix(o, c.ip+" ") {
				got = append(got, o)
			}
		}
		g.check("peerhealth", "a caller is not a peer: "+c.ip+", "+c.how, len(got) == 0, "no record", fmt.Sprint(got))
	}
	g.check("peerhealth", "no record for anyone else", len(others) == 0, "none", fmt.Sprint(others))

	var ports []string
	accepted := map[uint32]uint64{}
	for _, p := range nr.GetAcceptPorts() {
		ports = append(ports, fmt.Sprintf("%d: %d", p.GetPort(), p.GetAccepted()))
		accepted[p.GetPort()] = p.GetAccepted()
	}
	lport2 := uint32(ln2.Addr().(*net.TCPAddr).Port)
	g.check("peerhealth", "the callers accepted in the capture, on each listener's port",
		upTo(accepted[lport], peerAccepts) && upTo(accepted[lport2], 1) && len(ports) == 2,
		short(fmt.Sprintf("%d: %d, %d: 1", lport, peerAccepts, lport2)), fmt.Sprint(ports))
	g.check("peerhealth", "the probe says how many state transitions the kernel skipped: every one the program's own count has",
		skipped >= kernelSkips, fmt.Sprintf(">= %d", kernelSkips), strconv.FormatUint(skipped, 10))
	g.check("peerhealth", "nothing lost", nr.GetPeerHealthLost() == 0 && nr.GetAcceptPortsLost() == 0, "0 and 0",
		fmt.Sprintf("%d and %d", nr.GetPeerHealthLost(), nr.GetAcceptPortsLost()))
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
