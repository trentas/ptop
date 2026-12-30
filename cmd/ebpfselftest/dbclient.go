//go:build linux && ebpf

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── dbclient: how long the target's databases take to answer (#230) ────────
//
// The target is this process, over blocking sockets, and the servers another. They speak
// what a client and a server of each protocol say first, and then requests of 16 bytes,
// which say how long the server is to think and how much it is to answer. So each
// server's line has one answer, against the target's own clock:
//
//   - a read at once, and a late one: the time to the answer, and the time it lay there;
//     after 120ms the kernel's own ACK has moved the stamp the first is read from
//   - what tells a database: the first bytes, --db-peer, the port; what tells none
//   - a request in two sends, and two requests at once
//   - a connection that broke, one that waits, and one of another process's
//   - a delay on the way: the round trip and the answer grow by it

const (
	dbServeSpec = "db-serve:" // <ip>:<port>,<how it begins>
	dbCallSpec  = "db-call:"  // <address>: another process's connection
	dbReq       = 16
	dbDelay     = 12 * time.Millisecond
)

func runDBPeer(spec string) {
	switch {
	case strings.HasPrefix(spec, dbServeSpec):
		at, how, _ := strings.Cut(strings.TrimPrefix(spec, dbServeSpec), ",")
		ln, err := net.Listen("tcp", at)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(ln.Addr().(*net.TCPAddr).Port)
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			go serveDB(c.(*net.TCPConn), how)
		}
	case strings.HasPrefix(spec, dbCallSpec):
		c, err := net.Dial("tcp", strings.TrimPrefix(spec, dbCallSpec))
		if err != nil {
			os.Exit(1)
		}
		_, _ = c.Write(pgStartup())
		_, _ = c.Read(make([]byte, 64))
		for range 5 {
			_, _ = c.Write(dbAsk('Q', 0, 8))
			_, _ = c.Read(make([]byte, 64))
		}
		os.Exit(0)
	}
}

func serveDB(c *net.TCPConn, how string) {
	defer c.Close()
	switch how {
	case "postgres":
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil {
			return
		}
		rest := make([]byte, binary.BigEndian.Uint32(h)-4)
		if _, err := io.ReadFull(c, rest); err != nil {
			return
		}
		if len(rest) == 4 {
			_, _ = c.Write([]byte("S"))
		} else {
			_, _ = c.Write([]byte("R\x00\x00\x00\x08\x00\x00\x00\x00"))
		}
	case "mysql":
		_, _ = c.Write(append([]byte{60, 0, 0, 0, 10}, make([]byte, 59)...))
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil {
			return
		}
		if _, err := io.ReadFull(c, make([]byte, int(h[0])|int(h[1])<<8)); err != nil {
			return
		}
		_, _ = c.Write([]byte("\x07\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00"))
	}
	b := make([]byte, dbReq)
	for {
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		think, _ := strconv.Atoi(string(b[1:8]))
		size, _ := strconv.Atoi(string(b[8:15]))
		time.Sleep(time.Duration(think) * time.Microsecond)
		if b[0] == 'K' {
			_ = c.SetLinger(0)
			return
		}
		if _, err := c.Write(make([]byte, size)); err != nil {
			return
		}
	}
}

func dbAsk(op byte, think time.Duration, size int) []byte {
	return []byte(fmt.Sprintf("%c%07d%07d\n", op, think.Microseconds(), size))
}

func pgStartup() []byte {
	body := "user\x00ptop-secret-user\x00database\x00d\x00\x00"
	b := binary.BigEndian.AppendUint32(nil, uint32(8+len(body)))
	return append(binary.BigEndian.AppendUint32(b, 3<<16), body...)
}

func pgSSLRequest() []byte { return []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f} }

func myHandshake() []byte {
	b := make([]byte, 36)
	copy(b, []byte{0, 0, 0, 1})
	binary.LittleEndian.PutUint32(b[4:], 0x00aa8a05|0x200&^0x800)
	binary.LittleEndian.PutUint32(b[8:], 1<<24)
	b[12] = 255
	b = append(b, "ptop-secret-user\x00\x00"...)
	b[0] = byte(len(b) - 4)
	return b
}

// dbSock is a blocking socket: Go's own waits in epoll, and reads when the bytes are there.
type dbSock struct {
	fd     int
	tx, rx uint64
	first  uint64 // the bytes before it was in the capture
}

func dbDial(addr string) (*dbSock, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	family, sa := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: int(ap.Port())})
	if ap.Addr().Is4() {
		sa.(*unix.SockaddrInet4).Addr = ap.Addr().As4()
	} else {
		family, sa = unix.AF_INET6, &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	if err := unix.Connect(fd, sa); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &dbSock{fd: fd}, nil
}

func (s *dbSock) send(b []byte) error {
	n, err := unix.Write(s.fd, b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	s.tx += uint64(max(n, 0))
	return err
}

func (s *dbSock) take(n int) error {
	b := make([]byte, n)
	for got := 0; got < n; {
		m, err := unix.Read(s.fd, b[got:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if m == 0 {
			return io.EOF
		}
		got += m
		s.rx += uint64(m)
	}
	return nil
}

func (s *dbSock) close() { _ = unix.Close(s.fd) }

// ask sends one request and reads its answer, after late. It returns the target's own time.
func (s *dbSock) ask(think, late time.Duration, size int) (time.Duration, error) {
	at := time.Now()
	if err := s.send(dbAsk('Q', think, size)); err != nil {
		return 0, err
	}
	time.Sleep(late)
	err := s.take(size)
	return time.Since(at), err
}

func checkDBClient(g *grader, pid int) {
	const axis = "dbclient"
	broken := func(what string, err error) { g.broken(axis, what, err) }

	type server struct {
		addr   string
		client time.Duration // the target's own time of its exchanges
		think  time.Duration
		socks  []*dbSock
	}
	servers := map[string]*server{}
	var ends []func()
	defer func() {
		for _, end := range ends {
			end()
		}
	}()
	serve := func(name, at, how string) *server {
		port, stop, err := startServingPeer(dbServeSpec + at + "," + how)
		if err != nil {
			broken("the server "+name, err)
			return nil
		}
		ends = append(ends, stop)
		ip, _, _ := net.SplitHostPort(at)
		s := &server{addr: net.JoinHostPort(ip, strconv.Itoa(port))}
		servers[name] = s
		return s
	}
	for _, s := range [][3]string{
		{"quick", "127.0.0.21:0", "postgres"},
		{"late", "127.0.0.22:0", "mysql"},
		{"later", "127.0.0.22:0", "mysql"},
		{"pieces", "127.0.0.21:0", "postgres"},
		{"several", "127.0.0.21:0", "postgres"},
		{"left", "127.0.0.21:0", "postgres"},
		{"tls", "127.0.0.21:0", "postgres"},
		{"broke", "127.0.0.21:0", "postgres"},
		{"waits", "127.0.0.21:0", "postgres"},
		{"older", "127.0.0.23:5432", "postgres"},
		{"encrypted", "127.0.0.23:3306", ""},
		{"web", "127.0.0.24:5432", ""},
		{"nobody", "127.0.0.24:0", ""},
		{"said", "127.0.0.25:0", ""},
		{"any", "127.0.0.26:0", ""},
		{"far", "127.0.0.4:0", "postgres"},
	} {
		if serve(s[0], s[1], s[2]) == nil {
			return
		}
	}
	six := ""
	if ln, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		six = "no IPv6 here"
	} else {
		_ = ln.Close()
		if serve("six", "[::1]:0", "postgres") == nil {
			return
		}
	}
	dial := func(name string, begin []byte, greeting, answer int) (*dbSock, bool) {
		s := servers[name]
		c, err := dbDial(s.addr)
		if err == nil {
			s.socks = append(s.socks, c)
			ends = append(ends, c.close)
			if greeting > 0 {
				err = c.take(greeting)
			}
		}
		at := time.Now()
		if err == nil && begin != nil {
			err = c.send(begin)
		}
		if err == nil && answer > 0 {
			err = c.take(answer)
		}
		if err != nil {
			broken("a connection to "+name, err)
			return nil, false
		}
		s.client += time.Since(at)
		return c, true
	}

	// One that is in use before the capture, and one that is only open.
	old, ok := dial("older", pgStartup(), 0, 9)
	if !ok {
		return
	}
	old.first = old.tx
	oldRx := old.rx
	servers["older"].client = 0

	delayed := ""
	if undo, err := delayLo("127.0.0.4", dbDelay); err == nil {
		defer undo()
	} else if delayed = err.Error(); !strings.Contains(delayed, "nknown") && !strings.Contains(delayed, "not found") {
		broken("a delay on the way", err)
		return
	}

	saidAt, anyAt := netip.MustParseAddrPort(servers["said"].addr), netip.MustParseAddrPort(servers["any"].addr)
	col := collector.NewDBClientEBPFCollector([]collector.DBPeer{
		{Addr: saidAt.Addr(), Port: saidAt.Port(), Kind: "redis"},
		{Port: anyAt.Port(), Kind: "cache"},
	})
	if err := col.Start(pid); err != nil {
		broken("the collector", err)
		return
	}
	defer col.Stop()

	const (
		quickN, quickThink = 60, 4 * time.Millisecond
		lateN, lateThink   = 40, time.Millisecond
		lateBy             = 25 * time.Millisecond
		laterFirst, laterN = 40, 10
		laterBy            = 120 * time.Millisecond
		piecesN, severalN  = 20, 30
		piecesGap          = 6 * time.Millisecond
		leftN, leftThink   = 20, 4 * time.Millisecond
	)
	run := func(name string, c *dbSock, n int, think, late time.Duration, size int) bool {
		for range n {
			d, err := c.ask(think, late, size)
			if err != nil {
				broken("a request to "+name, err)
				return false
			}
			servers[name].client += d
			servers[name].think += think
		}
		return true
	}
	quick, ok := dial("quick", pgStartup(), 0, 9)
	if !ok || !run("quick", quick, quickN, quickThink, 0, 3000) {
		return
	}
	// Another process's, to the same server.
	if err := peerCmd(dbCallSpec + servers["quick"].addr).Run(); err != nil {
		broken("another process", err)
		return
	}
	late, ok := dial("late", myHandshake(), 64, 11)
	if !ok || !run("late", late, lateN, lateThink, lateBy, 100) {
		return
	}
	later, ok := dial("later", myHandshake(), 64, 11)
	// A new connection's data is acknowledged at once; after some, by a timer of 40ms.
	if !ok || !run("later", later, laterFirst, 0, 0, 100) || !run("later", later, laterN, lateThink, laterBy, 100) {
		return
	}
	// One request in two sends: the server has nothing to answer before the second.
	pieces, ok := dial("pieces", pgStartup(), 0, 9)
	for range piecesN {
		if !ok {
			return
		}
		ask := dbAsk('Q', time.Millisecond, 50)
		err := pieces.send(ask[:9])
		time.Sleep(piecesGap)
		if err == nil {
			err = pieces.send(ask[9:])
		}
		if err == nil {
			err = pieces.take(50)
		}
		if err != nil {
			broken("a request in pieces", err)
			return
		}
	}
	// Two at once: the first's answer lies there as the second goes out.
	several, ok := dial("several", pgStartup(), 0, 9)
	for range severalN {
		if !ok {
			return
		}
		err := several.send(dbAsk('Q', 0, 20))
		time.Sleep(3 * time.Millisecond)
		if err == nil {
			err = several.send(dbAsk('Q', 0, 20))
		}
		if err == nil {
			err = several.take(40)
		}
		if err != nil {
			broken("two requests at once", err)
			return
		}
	}
	// A request goes out with the end of the last answer unread: that is not the answer to it.
	left, ok := dial("left", pgStartup(), 0, 9)
	if !ok {
		return
	}
	err := errors.Join(left.send(dbAsk('Q', 0, 40)), left.take(20))
	for range leftN {
		err = errors.Join(err, left.send(dbAsk('Q', leftThink, 40)), left.take(20), left.take(20))
	}
	if err != nil {
		broken("a request with an answer half read", err)
		return
	}
	// TLS asked for: its first four exchanges are the setup, whatever they send.
	tls, ok := dial("tls", pgSSLRequest(), 0, 1)
	for i := range 5 {
		if !ok {
			return
		}
		ask := dbAsk('Q', 500*time.Microsecond, 10)
		if errors.Join(tls.send(ask[:4]), tls.send(ask[4:]), tls.take(10)) != nil {
			broken("a TLS connection", fmt.Errorf("exchange %d", i))
			return
		}
	}
	broke, ok := dial("broke", pgStartup(), 0, 9)
	if !ok {
		return
	}
	if err := broke.send(dbAsk('K', time.Millisecond, 0)); err != nil {
		broken("a request that is not answered", err)
		return
	}
	if err := broke.take(1); err == nil {
		broken("a request that is not answered", errors.New("it was"))
		return
	}
	if !run("older", old, 10, time.Millisecond, 0, 70) {
		return
	}
	enc, ok := dial("encrypted", []byte("\x16\x03\x01\x00\x0b\x01ptop-hello"), 0, 0)
	if !ok || !run("encrypted", enc, 0, 0, 0, 0) {
		return
	}
	for _, name := range []string{"web", "nobody"} {
		c, ok := dial(name, dbAsk('Q', 0, 5), 0, 5)
		if !ok || !run(name, c, 3, 0, 0, 5) {
			return
		}
	}
	for _, name := range []string{"said", "any"} {
		c, ok := dial(name, nil, 0, 0)
		if !ok || !run(name, c, 5, time.Millisecond, 0, 30) {
			return
		}
	}
	if six == "" {
		c, ok := dial("six", pgStartup(), 0, 9)
		if !ok || !run("six", c, 5, 0, 0, 30) {
			return
		}
	}
	if far, ok := dial("far", pgStartup(), 0, 9); !ok || !run("far", far, 15, quickThink, 0, 100) {
		return
	}
	waits, ok := dial("waits", pgStartup(), 0, 9)
	if !ok || waits.send(dbAsk('Q', 9*time.Second, 1)) != nil {
		return
	}
	asked := time.Now()

	var last collector.DBClients
	for end := time.After(5 * time.Second); last.Timestamp.Before(asked.Add(700 * time.Millisecond)); {
		select {
		case v := <-col.Subscribe():
			last = v.(collector.DBClients)
		case <-end:
			broken("a reading", errors.New("none in 5s"))
			return
		}
	}
	if text, _ := json.Marshal(last); strings.Contains(string(text), "secret") || strings.Contains(string(text), "hello") {
		g.check(axis, "nothing of what was sent is in a reading", false, "no text", string(text))
	} else {
		g.check(axis, "nothing of what was sent is in a reading", true, "", "")
	}
	line := func(name string) collector.DBClientPeer {
		at := netip.MustParseAddrPort(servers[name].addr)
		for _, p := range last.Peers {
			if p.Address == at.Addr().String() && p.Port == at.Port() {
				return p
			}
		}
		return collector.DBClientPeer{}
	}
	ms := func(ns uint64) string { return fmt.Sprintf("%.3fms", float64(ns)/1e6) }
	mean := func(sum, n uint64) time.Duration { return time.Duration(sum / max(n, 1)) }
	known := func(name, what, kind string, by collector.DBDetectedBy, conns, unproven, older, exchanges uint64) collector.DBClientPeer {
		p := line(name)
		g.check(axis, what, p.Kind == kind && p.DetectedBy == by && p.Connections == conns && p.UnprovenConnections == unproven && p.OlderConnections == older && p.Exchanges == exchanges,
			fmt.Sprintf("%s by %d, %d connection(s), %d unproven, %d older, %d exchanges", kind, by, conns, unproven, older, exchanges),
			fmt.Sprintf("%s by %d, %d connection(s), %d unproven, %d older, %d exchanges", p.Kind, p.DetectedBy, p.Connections, p.UnprovenConnections, p.OlderConnections, p.Exchanges))
		return p
	}
	between := func(what string, got, lo, hi time.Duration) {
		g.check(axis, what, got >= lo && got <= hi, fmt.Sprintf("%v to %v", lo, hi), got.String())
	}
	const pg, my = collector.DBPostgreSQL, collector.DBMySQL
	const byProtocol, byConfig, byPort = collector.DBDetectedByProtocol, collector.DBDetectedByConfig, collector.DBDetectedByPort

	p := known("quick", "PostgreSQL by its first bytes on any port, and of the target's alone", pg, byProtocol, 1, 0, 0, quickN+1)
	took := time.Duration(p.AnswerSumNs + p.UnreadSumNs)
	between("its time is the target's own, but for the calls", servers["quick"].client-took, 0, servers["quick"].client/10)
	between("the server's time is in the answer", mean(p.AnswerSumNs, p.Exchanges), quickThink*quickN/(quickN+1), mean(uint64(servers["quick"].client), p.Exchanges))
	between("a read that waits for the answer leaves it unread for no time", mean(p.UnreadSumNs, p.Exchanges), 0, 500*time.Microsecond)
	g.check(axis, "every byte, each way", p.TxBytes == quick.tx && p.RxBytes == quick.rx, fmt.Sprint(quick.tx, " ", quick.rx), fmt.Sprint(p.TxBytes, " ", p.RxBytes))
	g.check(axis, "one request at a time is not pipelined", p.Overlapped == 0 && p.Early == 0 && p.Failed == 0, "0 0 0", fmt.Sprint(p.Overlapped, p.Early, p.Failed))
	g.check(axis, "to a µs, and not to the kernel's tick", p.Estimated <= quickN/10, fmt.Sprintf("%d at most", quickN/10), fmt.Sprint(p.Estimated))
	g.note(axis, "quick: the target's %s, the probe's %s, of it unread %s, %d to a tick", ms(uint64(servers["quick"].client)), ms(uint64(took)), ms(p.UnreadSumNs), p.Estimated)

	p = known("late", "MySQL by its first bytes, its server's greeting in no exchange", my, byProtocol, 1, 0, 0, lateN+1)
	between("a late read is not the server's time", mean(p.AnswerSumNs, lateN), lateThink, lateThink+3*time.Millisecond)
	between("it is the target's", mean(p.UnreadSumNs, lateN), lateBy-lateThink-3*time.Millisecond, lateBy+time.Millisecond)
	g.check(axis, "every byte, each way, with the greeting", p.TxBytes == late.tx && p.RxBytes == late.rx, fmt.Sprint(late.tx, " ", late.rx), fmt.Sprint(p.TxBytes, " ", p.RxBytes))
	g.note(axis, "late: the answer %s, unread %s, %d to a tick", ms(uint64(mean(p.AnswerSumNs, lateN))), ms(uint64(mean(p.UnreadSumNs, lateN))), p.Estimated)

	p = known("later", "a read later than the kernel's own ACK", my, byProtocol, 1, 0, 0, laterFirst+laterN+1)
	g.check(axis, "the stamp that the ACK moved is not taken", p.Estimated >= laterN, fmt.Sprintf("%d to a tick, or more", laterN), fmt.Sprint(p.Estimated))
	between("the answer is known to a tick still", mean(p.AnswerSumNs, laterN), 0, lateThink+11*time.Millisecond)
	between("and so is the time unread", mean(p.UnreadSumNs, laterN), laterBy-lateThink-11*time.Millisecond, laterBy+2*time.Millisecond)
	g.note(axis, "later: the answer %s, unread %s, %d to a tick", ms(uint64(mean(p.AnswerSumNs, laterN))), ms(uint64(mean(p.UnreadSumNs, laterN))), p.Estimated)

	p = known("pieces", "a request in two sends is one exchange", pg, byProtocol, 1, 0, 0, piecesN+1)
	g.check(axis, "it is overlapped, and not two requests", p.Overlapped == piecesN && p.Early == 0, fmt.Sprint(piecesN, " 0"), fmt.Sprint(p.Overlapped, " ", p.Early))
	between("its time is from the second", mean(p.AnswerSumNs, piecesN), time.Millisecond, piecesGap-time.Millisecond)
	p = known("left", "a request with an answer half read", pg, byProtocol, 1, 0, 0, leftN+2)
	between("has its own answer's time", mean(p.AnswerSumNs, leftN), leftThink, leftThink+2*time.Millisecond)
	p = known("several", "two requests at once are one exchange", pg, byProtocol, 1, 0, 0, severalN+1)
	g.check(axis, "the answer was to the first of them", p.Overlapped == severalN && p.Early == severalN, fmt.Sprint(severalN, " ", severalN), fmt.Sprint(p.Overlapped, " ", p.Early))
	p = known("tls", "a connection that asks for TLS", pg, byProtocol, 1, 0, 0, 6)
	g.check(axis, "its first four exchanges are not judged", p.Setup == 4 && p.Overlapped == 2, "4 2", fmt.Sprint(p.Setup, " ", p.Overlapped))

	p = known("broke", "a connection that broke with a request out", pg, byProtocol, 1, 0, 0, 1)
	g.check(axis, "is failed, and gone", p.Failed == 1 && p.Open == 0 && p.Waiting == 0, "1 0 0", fmt.Sprint(p.Failed, p.Open, p.Waiting))
	p = known("waits", "a request that is out is in no exchange", pg, byProtocol, 1, 0, 0, 1)
	g.check(axis, "and is told as waiting", p.Open == 1 && p.Waiting == 1, "1 1", fmt.Sprint(p.Open, " ", p.Waiting))
	between("since it was sent", time.Duration(p.LongestWaitNs), 500*time.Millisecond, 3*time.Second)

	p = known("older", "one in use before the capture, by its port", pg, byPort, 1, 1, 1, 10)
	g.check(axis, "with what went since", p.TxBytes == old.tx-old.first && p.RxBytes == old.rx-oldRx, fmt.Sprint(old.tx-old.first, " ", old.rx-oldRx), fmt.Sprint(p.TxBytes, " ", p.RxBytes))
	known("encrypted", "one that begins with TLS, by its port, and it is not older", my, byPort, 1, 1, 0, 0)
	g.check(axis, "another protocol on a database's port is no database", line("web").Kind == "" && line("nobody").Kind == "", "neither", line("web").Kind+line("nobody").Kind)
	known("said", "one the user named", "redis", byConfig, 1, 1, 0, 5)
	known("any", "and one by its port on any host", "cache", byConfig, 1, 1, 0, 5)
	if six != "" {
		g.skip(axis, "over IPv6", six)
	} else {
		known("six", "over IPv6", pg, byProtocol, 1, 0, 0, 6)
	}
	p = known("far", "a server that is further away", pg, byProtocol, 1, 0, 0, 16)
	if delayed != "" {
		g.skip(axis, "a delay on the way", delayed)
	} else {
		between("the round trip has the delay", mean(p.RTTSumUs*1000, p.RTTSamples), dbDelay, dbDelay+3*time.Millisecond)
		between("the answer has the same, beside the server's time", mean(p.AnswerSumNs, p.Exchanges)-quickThink*15/16, dbDelay, dbDelay+3*time.Millisecond)
	}
	g.check(axis, "nothing had no room, or was skipped", last.LostConnections == 0 && last.SkippedRuns == 0, "0 0", fmt.Sprint(last.LostConnections, " ", last.SkippedRuns))
}
