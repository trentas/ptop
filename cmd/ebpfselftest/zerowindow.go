//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── zerowindow: which side stopped reading (#229) ─────────────────────────
//
// A connection stalls when one side stops reading: its receive window fills,
// and the other side's data waits. The case plants each side against peers in
// another process, and grades a --for report and the readings on the bus
// against what the target's own sockets say (TCP_INFO, SIOCINQ, SIOCOUTQNSD):
//
//   - 127.0.0.11: a dependency that reads nothing for zwPause while the
//     target writes zwBig to it, and talks every 100ms meanwhile. Mid-stall
//     its row's send window is 0, and the time waited is the kernel's own
//     rwnd_limited. So is the peer's record, from the receives: a wait still
//     open counts at each sample. After, the record holds exactly what
//     TCP_INFO says it waited, and one connection.
//   - 127.0.0.12: a dependency that sends zwFlood, which the target does not
//     read: its receive window is 0, its unread bytes SIOCINQ's, full since
//     the last data TCP_INFO saw.
//   - 127.0.0.13: a caller uploading zwFlood, of which the target reads
//     zwReq bytes and then nothing; 127.0.0.14: a caller that reads none of
//     the target's answer. A stall on each side, and neither caller a peer.
//   - 127.0.0.15: a peer answered at once, every 100ms: no stall, no wait.
//   - 127.0.0.16: a connection opened before the capture, which waited on its
//     peer's window then. That wait is not the capture's: the row has no
//     count until the program samples it, and its close is the first sample.
//
// The stalls of 12, 13 and 14 hold past the window's end, so they are the
// report's window_stalls.

const (
	zwSinkSpec   = "zw-sink:"   // <ip>,<pause ms>[,talk]: accepts one, reads nothing for the pause (talking every 100ms), then drains
	zwFloodSpec  = "zw-flood:"  // <ip>,<bytes>: accepts one, writes bytes, then drains until EOF
	zwUploadSpec = "zw-upload:" // <src>,<dst>,<bytes>: a caller that writes bytes, then drains until EOF
	zwNoReadSpec = "zw-noread:" // <src>,<dst>: a caller that sends a request and reads nothing
	zwBig        = 8 << 20
	zwFlood      = 4 << 20
	zwReq        = 100
	zwPause      = 2500 * time.Millisecond
	zwPrePause   = 1500 * time.Millisecond
)

// runZeroWindowPeer runs the zerowindow case's peers in their own process.
func runZeroWindowPeer(spec string) {
	listenOne := func(ip string) net.Conn {
		ln, err := net.Listen("tcp4", ip+":0")
		if err != nil {
			os.Exit(1)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		c, err := ln.Accept()
		if err != nil {
			os.Exit(1)
		}
		_ = ln.Close()
		return c
	}
	dial := func(src, dst string) net.Conn {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		c, err := d.Dial("tcp4", dst)
		if err != nil {
			os.Exit(1)
		}
		return c
	}
	switch {
	case strings.HasPrefix(spec, zwSinkSpec):
		f := strings.Split(strings.TrimPrefix(spec, zwSinkSpec), ",")
		ms, _ := strconv.Atoi(f[1])
		c := listenOne(f[0])
		end := time.Now().Add(time.Duration(ms) * time.Millisecond)
		for len(f) > 2 && time.Now().Before(end) {
			if _, err := c.Write(make([]byte, zwReq)); err != nil {
				os.Exit(1)
			}
			time.Sleep(100 * time.Millisecond)
		}
		time.Sleep(time.Until(end))
		_, _ = io.Copy(io.Discard, c)
		os.Exit(0)
	case strings.HasPrefix(spec, zwFloodSpec):
		f := strings.Split(strings.TrimPrefix(spec, zwFloodSpec), ",")
		n, _ := strconv.Atoi(f[1])
		c := listenOne(f[0])
		if _, err := c.Write(make([]byte, n)); err != nil {
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, c)
		os.Exit(0)
	case strings.HasPrefix(spec, zwUploadSpec):
		f := strings.Split(strings.TrimPrefix(spec, zwUploadSpec), ",")
		n, _ := strconv.Atoi(f[2])
		c := dial(f[0], f[1])
		if _, err := c.Write(make([]byte, n)); err != nil {
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, c)
		os.Exit(0)
	case strings.HasPrefix(spec, zwNoReadSpec):
		f := strings.Split(strings.TrimPrefix(spec, zwNoReadSpec), ",")
		c := dial(f[0], f[1])
		if _, err := c.Write(make([]byte, zwReq)); err != nil {
			os.Exit(1)
		}
		time.Sleep(time.Hour)
	}
}

// tcpInfo is the target's own view of one of its sockets.
func tcpInfo(c net.Conn) (*unix.TCPInfo, error) {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return nil, err
	}
	var info *unix.TCPInfo
	var serr error
	if err := rc.Control(func(fd uintptr) { info, serr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) }); err != nil {
		return nil, err
	}
	return info, serr
}

// sockQueue is a socket's queue: SIOCINQ (unread), SIOCOUTQ (not
// acknowledged) or SIOCOUTQNSD (not sent).
func sockQueue(c net.Conn, req uint) (int, error) {
	rc, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var n int
	var serr error
	if err := rc.Control(func(fd uintptr) { n, serr = unix.IoctlGetInt(int(fd), req) }); err != nil {
		return 0, err
	}
	return n, serr
}

// drained waits until everything written on c is acknowledged.
func drained(c net.Conn, within time.Duration) error {
	end := time.Now().Add(within)
	for time.Now().Before(end) {
		n, err := sockQueue(c, unix.SIOCOUTQ)
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("data still unacknowledged after %v", within)
}

// midStall is a reading of the stalled dependency's row, beside what its own
// socket said when the reading arrived.
type midStall struct {
	row    collector.NetConn
	record *uint64       // the peer's record, in ticks, from the same reading
	tcpiMs float64       // rwnd_limited, the open interval included
	since  time.Duration // since the write began
}

func checkZeroWindow(g *grader, pid int) {
	const window = 7 * time.Second
	const conn, unk = pb.ConnOrigin_CONN_ORIGIN_CONNECTED, pb.ConnOrigin_CONN_ORIGIN_UNSPECIFIED

	var stops []func()
	defer func() {
		for _, s := range stops {
			s()
		}
	}()
	serving := func(ip, spec string) (string, bool) {
		port, stop, err := startServingPeer(spec)
		if err != nil {
			g.broken("zerowindow", "the peer on "+ip, err)
			return "", false
		}
		stops = append(stops, stop)
		return fmt.Sprintf("%s:%d", ip, port), true
	}
	sinkAddr, ok := serving("127.0.0.11", fmt.Sprintf("%s127.0.0.11,%d,talk", zwSinkSpec, zwPause.Milliseconds()))
	if !ok {
		return
	}
	floodAddr, ok := serving("127.0.0.12", fmt.Sprintf("%s127.0.0.12,%d", zwFloodSpec, zwFlood))
	if !ok {
		return
	}
	echoAddr, ok := serving("127.0.0.15", peerServeSpec+"127.0.0.15")
	if !ok {
		return
	}
	preAddr, ok := serving("127.0.0.16", fmt.Sprintf("%s127.0.0.16,%d", zwSinkSpec, zwPrePause.Milliseconds()))
	if !ok {
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		g.broken("zerowindow", "listen", err)
		return
	}
	defer ln.Close()

	// Before the capture: a connection whose data waited on its peer's window.
	pre, err := net.Dial("tcp4", preAddr)
	if err != nil {
		g.broken("zerowindow", "connect before the capture", err)
		return
	}
	defer pre.Close()
	if _, err := pre.Write(make([]byte, zwFlood/2)); err != nil {
		g.broken("zerowindow", "the wait before the capture", err)
		return
	}
	if err := drained(pre, 10*time.Second); err != nil {
		g.broken("zerowindow", "the wait before the capture", err)
		return
	}
	preInfo, err := tcpInfo(pre)
	if err != nil || time.Duration(preInfo.Rwnd_limited)*time.Microsecond < zwPrePause*2/3 {
		g.broken("zerowindow", "the wait before the capture", fmt.Errorf("rwnd_limited %v (%v)", time.Duration(preInfo.Rwnd_limited)*time.Microsecond, err))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{
		PID:     pid,
		Disable: onlySubsystems(collector.SubsystemNetwork),
		ListCap: report.CollectorListCap,
	})
	defer feed.Stop()

	var (
		mu         sync.Mutex
		tickNs     float64
		sink       net.Conn
		writeBegan time.Time
		mid        *midStall
		preRows    []collector.NetConn
		opened     bool
		firstOnce  sync.Once
		first      = make(chan struct{})
	)
	h := feed.Bus.AddHandler(func(v any) {
		switch x := v.(type) {
		case collector.NetThroughputSample:
			mu.Lock()
			if x.TickNs > 0 {
				tickNs = x.TickNs
			}
			// A reading's connections go out before its throughput sample.
			for _, p := range x.PeerHealth {
				if mid != nil && mid.record == nil && p.Peer == "127.0.0.11" && p.Origin == collector.ConnOriginConnected {
					mid.record = &p.RwndTicks
				}
			}
			if opened {
				firstOnce.Do(func() { close(first) })
			}
			mu.Unlock()
		case []collector.NetConn:
			mu.Lock()
			defer mu.Unlock()
			for _, c := range x {
				switch c.Remote {
				case pre.RemoteAddr().String():
					preRows = append(preRows, c)
				case sinkAddr:
					since := time.Since(writeBegan)
					if mid != nil || writeBegan.IsZero() || since < zwPause*3/5 || !c.SendWaiting {
						continue
					}
					if info, err := tcpInfo(sink); err == nil {
						mid = &midStall{row: c, tcpiMs: float64(info.Rwnd_limited) / 1e3, since: since}
					}
				}
			}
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
		g.broken("zerowindow", "open the window", x.err)
		return
	case <-time.After(10 * time.Second):
		g.broken("zerowindow", "open the window", errors.New("still not open after 10s"))
		return
	}
	mu.Lock()
	opened = true
	mu.Unlock()
	select {
	case <-first:
	case <-time.After(3 * time.Second):
		g.broken("zerowindow", "the window's first reading", errors.New("no throughput sample within 3s of the window opening"))
		return
	}
	windowOpen := time.Now()

	// The plants.
	sinkC, err := net.Dial("tcp4", sinkAddr)
	if err != nil {
		g.broken("zerowindow", "connect to 127.0.0.11", err)
		return
	}
	defer sinkC.Close()
	flood, err := net.Dial("tcp4", floodAddr)
	if err != nil {
		g.broken("zerowindow", "connect to 127.0.0.12", err)
		return
	}
	defer flood.Close()
	echo, err := net.Dial("tcp4", echoAddr)
	if err != nil {
		g.broken("zerowindow", "connect to 127.0.0.15", err)
		return
	}
	defer echo.Close()
	for _, spec := range []string{fmt.Sprintf("%s127.0.0.13,%s,%d", zwUploadSpec, ln.Addr(), zwFlood), zwNoReadSpec + "127.0.0.14," + ln.Addr().String()} {
		cmd := peerCmd(spec)
		if err := cmd.Start(); err != nil {
			g.broken("zerowindow", "a caller", err)
			return
		}
		stops = append(stops, func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	var upload, noread net.Conn
	for range 2 {
		c, err := ln.Accept()
		if err != nil {
			g.broken("zerowindow", "accept", err)
			return
		}
		defer c.Close()
		if strings.HasPrefix(c.RemoteAddr().String(), "127.0.0.13:") {
			upload = c
		} else {
			noread = c
		}
	}
	if upload == nil || noread == nil {
		g.broken("zerowindow", "accept", errors.New("the two callers were not 127.0.0.13 and 127.0.0.14"))
		return
	}

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		plantErr error
		sinkMs   float64 // the dependency's wait, by its own socket
	)
	fail := func(err error) {
		errMu.Lock()
		plantErr = errors.Join(plantErr, err)
		errMu.Unlock()
	}
	stopEcho := make(chan struct{})
	wg.Add(4)
	go func() { // 11: the target writes into a peer that stopped reading
		defer wg.Done()
		mu.Lock()
		sink, writeBegan = sinkC, time.Now()
		mu.Unlock()
		go func() { _, _ = io.Copy(io.Discard, sinkC) }() // what it says meanwhile
		if _, err := sinkC.Write(make([]byte, zwBig)); err != nil {
			fail(fmt.Errorf("write to 127.0.0.11: %w", err))
			return
		}
		if err := drained(sinkC, 10*time.Second); err != nil {
			fail(fmt.Errorf("127.0.0.11: %w", err))
			return
		}
		info, err := tcpInfo(sinkC)
		if err != nil {
			fail(err)
			return
		}
		mu.Lock()
		sinkMs = float64(info.Rwnd_limited) / 1e3
		mu.Unlock()
		_ = sinkC.Close()
	}()
	go func() { // 13: read the request's first bytes, then stop
		defer wg.Done()
		if _, err := io.ReadFull(upload, make([]byte, zwReq)); err != nil {
			fail(fmt.Errorf("read from 127.0.0.13: %w", err))
		}
	}()
	go func() { // 14: answer a caller that reads nothing
		defer wg.Done()
		if _, err := io.ReadFull(noread, make([]byte, zwReq)); err != nil {
			fail(fmt.Errorf("read from 127.0.0.14: %w", err))
			return
		}
		_ = noread.SetWriteDeadline(time.Now().Add(window + 10*time.Second))
		go func() { _, _ = noread.Write(make([]byte, zwBig)) }()
	}()
	go func() { // 15: a peer answered at once
		defer wg.Done()
		for {
			if err := request(echo); err != nil {
				fail(fmt.Errorf("127.0.0.15: %w", err))
				return
			}
			select {
			case <-stopEcho:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	// 16, idle since before the capture, closes midway: its first sample.
	time.Sleep(2 * time.Second)
	_ = pre.Close()

	var x captureResult
	select {
	case x = <-res:
	case <-time.After(window + 10*time.Second):
		g.broken("zerowindow", "close the window", errors.New("Capture did not return"))
		return
	}
	// The target's own sockets, still stalled.
	type own struct {
		info  *unix.TCPInfo
		queue int
		err   error
	}
	read := func(c net.Conn, req uint) own {
		info, err := tcpInfo(c)
		n, qerr := sockQueue(c, req)
		return own{info: info, queue: n, err: errors.Join(err, qerr)}
	}
	floodOwn, uploadOwn, noreadOwn := read(flood, unix.SIOCINQ), read(upload, unix.SIOCINQ), read(noread, unix.SIOCOUTQNSD)
	planted := time.Since(windowOpen)
	close(stopEcho)
	_ = noread.Close()
	wg.Wait()
	if plantErr != nil {
		g.broken("zerowindow", "plant the stalls", plantErr)
		return
	}
	if err := errors.Join(floodOwn.err, uploadOwn.err, noreadOwn.err); err != nil {
		g.broken("zerowindow", "the target's own sockets", err)
		return
	}
	if x.err != nil {
		g.broken("zerowindow", "close the window", x.err)
		return
	}
	nr := x.r.GetNetwork()
	mu.Lock()
	tick, midRow, sinkWaited, preSeen := tickNs, mid, sinkMs, preRows
	mu.Unlock()
	tickMs := tick / 1e6
	g.check("zerowindow", "the kernel's tick, measured", tick > 0, "a tick", fmt.Sprintf("%.0fns", tick))
	if tick <= 0 {
		return
	}
	within := func(got, want, lo, hi float64) bool { return got >= want-lo && got <= want+hi }

	// The plant itself: each stall, by the target's own sockets.
	g.check("zerowindow", "the planted stall: 127.0.0.11's data waited on its window, by the target's own socket",
		sinkWaited >= float64(zwPause.Milliseconds())*0.8, fmt.Sprintf(">= %.0fms", float64(zwPause.Milliseconds())*0.8), fmt.Sprintf("%.0fms", sinkWaited))

	// 11, mid-stall: the window and the open wait.
	got := "none"
	if midRow != nil {
		got = "present"
	}
	if g.check("zerowindow", "127.0.0.11 mid-stall: a reading of its row", midRow != nil, "present", got) {
		r := midRow.row
		g.check("zerowindow", "127.0.0.11 mid-stall: the peer's window is 0, data unsent",
			r.WindowsRead && r.SendWindow == 0 && r.UnsentBytes > 0, "send window 0, unsent > 0",
			fmt.Sprintf("read %v, window %d, unsent %d", r.WindowsRead, r.SendWindow, r.UnsentBytes))
		g.check("zerowindow", "127.0.0.11 mid-stall: waited what its socket says, up to the reading",
			r.RwndMeasured && within(r.RwndLimitedMs, midRow.tcpiMs, 300, tickMs) && r.SendWaitMs <= r.RwndLimitedMs+tickMs,
			fmt.Sprintf("%.0fms, less up to 300ms since the reading; the open wait no more", midRow.tcpiMs),
			fmt.Sprintf("%.0fms, open %.0fms, %v into the stall", r.RwndLimitedMs, r.SendWaitMs, midRow.since.Round(time.Millisecond)))
		recMs := -1.0
		if midRow.record != nil {
			recMs = float64(*midRow.record) * tickMs
		}
		g.check("zerowindow", "127.0.0.11 mid-stall: the peer's record holds the open wait, from the receives",
			within(recMs, midRow.tcpiMs, 300, tickMs), fmt.Sprintf("%.0fms, less up to 300ms: a sample every 100ms, and the reading's lag", midRow.tcpiMs),
			fmt.Sprintf("%.0fms", recMs))
	}

	recs := map[string]*pb.PeerHealthReport{}
	for _, r := range nr.GetPeerHealth() {
		recs[r.GetPeer()+" "+r.GetOrigin().String()] = r
	}
	rec := func(peer string, origin pb.ConnOrigin) *pb.PeerHealthReport {
		r := recs[peer+" "+origin.String()]
		g.check("zerowindow", peer+": a record, "+origin.String(), r != nil, "present", fmt.Sprint(len(recs), " records: ", keys(recs)))
		return r
	}
	if r := rec("127.0.0.11", conn); r != nil {
		g.check("zerowindow", "127.0.0.11: the record's wait is its socket's, to the tick",
			r.RwndLimitedMs != nil && within(r.GetRwndLimitedMs(), sinkWaited, tickMs, tickMs) && r.GetRwndLimitedConns() == 1,
			fmt.Sprintf("%.0fms ± %.0fms, 1 connection", sinkWaited, tickMs),
			fmt.Sprintf("%.1fms, %d", r.GetRwndLimitedMs(), r.GetRwndLimitedConns()))
	}
	if r := rec("127.0.0.15", conn); r != nil {
		g.check("zerowindow", "127.0.0.15, answered at once: no wait", r.RwndLimitedMs != nil && r.GetRwndLimitedMs() == 0 && r.GetRwndLimitedConns() == 0,
			"0ms, 0 connections", fmt.Sprintf("%s, %d", fmtOpt(r.RwndLimitedMs), r.GetRwndLimitedConns()))
	}
	if r := rec("127.0.0.16", unk); r != nil {
		g.check("zerowindow", "127.0.0.16, waited before the capture: none of it counted", r.RwndLimitedMs != nil && r.GetRwndLimitedMs() == 0,
			fmt.Sprintf("0ms (it waited %v before)", time.Duration(preInfo.Rwnd_limited)*time.Microsecond), fmtOpt(r.RwndLimitedMs))
	}
	for _, p := range []string{"127.0.0.13", "127.0.0.14"} {
		var got []string
		for k := range recs {
			if strings.HasPrefix(k, p+" ") {
				got = append(got, k)
			}
		}
		g.check("zerowindow", p+", a caller: no peer record", len(got) == 0, "none", fmt.Sprint(got))
	}
	var unbaselined bool
	for _, c := range preSeen {
		unbaselined = unbaselined || c.RwndMeasured
	}
	g.check("zerowindow", "127.0.0.16's row: no wait counted before its first sample",
		len(preSeen) > 0 && !unbaselined, "absent on every reading", fmt.Sprintf("%d readings, one counted: %v", len(preSeen), unbaselined))

	// The stalls at the window's end.
	stalls := map[string]*pb.NetConn{}
	for _, c := range nr.GetWindowStalls() {
		stalls[c.GetRemote()] = c
	}
	g.check("zerowindow", "the window's stalls: 12, 13 and 14, nothing else",
		nr.GetTotalWindowStalls() == 3 && stalls[floodAddr] != nil && stalls[upload.RemoteAddr().String()] != nil && stalls[noread.RemoteAddr().String()] != nil,
		"3: "+floodAddr+", 127.0.0.13, 127.0.0.14", fmt.Sprint(nr.GetTotalWindowStalls(), ": ", keys(stalls)))
	targetSide := func(name string, c *pb.NetConn, o own) {
		if c == nil {
			return
		}
		lastData := float64(o.info.Last_data_recv)
		g.check("zerowindow", name+": the target's window is full, its unread bytes the socket's",
			c.RecvWindow != nil && c.GetRecvWindow() == 0 && c.UnreadBytes != nil && c.GetUnreadBytes() == uint64(o.queue),
			fmt.Sprintf("window 0, %d unread", o.queue), fmt.Sprintf("window %v, %v unread", fmtOpt(c.RecvWindow), fmtOpt(c.UnreadBytes)))
		g.check("zerowindow", name+": full since the last data the socket saw",
			c.RecvFullMs != nil && within(c.GetRecvFullMs(), lastData, 1000, tickMs) && c.GetRecvFullMs() <= float64(planted.Milliseconds()),
			fmt.Sprintf("%.0fms, less up to 1s since the reading", lastData), fmtOpt(c.RecvFullMs))
	}
	targetSide("127.0.0.12", stalls[floodAddr], floodOwn)
	targetSide("127.0.0.13", stalls[upload.RemoteAddr().String()], uploadOwn)
	if c := stalls[noread.RemoteAddr().String()]; c != nil {
		waited := float64(noreadOwn.info.Rwnd_limited) / 1e3
		g.check("zerowindow", "127.0.0.14: the peer's window is 0, the target's unsent bytes the socket's",
			c.SendWindow != nil && c.GetSendWindow() == 0 && c.UnsentBytes != nil && c.GetUnsentBytes() == uint64(noreadOwn.queue),
			fmt.Sprintf("window 0, %d unsent", noreadOwn.queue), fmt.Sprintf("window %v, %v unsent", fmtOpt(c.SendWindow), fmtOpt(c.UnsentBytes)))
		g.check("zerowindow", "127.0.0.14: waited what its socket says, the open wait within it",
			c.RwndLimitedMs != nil && c.SendWaitMs != nil && within(c.GetRwndLimitedMs(), waited, 1000, tickMs) && c.GetSendWaitMs() <= c.GetRwndLimitedMs()+tickMs,
			fmt.Sprintf("%.0fms, less up to 1s since the reading", waited),
			fmt.Sprintf("%v, open %v", fmtOpt(c.RwndLimitedMs), fmtOpt(c.SendWaitMs)))
	}
	for _, c := range nr.GetConns() {
		if c.GetRemote() == echo.RemoteAddr().String() {
			g.check("zerowindow", "127.0.0.15's row: no wait", c.RwndLimitedMs != nil && c.GetRwndLimitedMs() == 0 && c.RecvFullMs == nil && c.SendWaitMs == nil,
				"0ms, nothing full or waiting", fmt.Sprintf("%v, full %v, waiting %v", fmtOpt(c.RwndLimitedMs), fmtOpt(c.RecvFullMs), fmtOpt(c.SendWaitMs)))
		}
	}
}

// fmtOpt prints an optional proto scalar, or "absent".
func fmtOpt[T uint32 | uint64 | float64](p *T) string {
	if p == nil {
		return "absent"
	}
	if f, ok := any(*p).(float64); ok {
		return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64)
	}
	return fmt.Sprint(*p)
}
