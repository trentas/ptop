//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/dns.c
var dnsSource []byte

// ─── dns: the queries sent, and what became of each (#237) ──────────────────
//
// Resolvers in this process answer as the case needs. A C program in a mount
// namespace with a resolv.conf of its own asks them, through glibc and through
// every shape of call a resolver library uses:
//
//   - 127.0.0.31 knows some names, and says of any other that it does not
//     exist. It drops the first query for lost.test, which glibc sends again
//     3s later; answers late.test after 5.4s, past the wait; and truncates
//     big.test over UDP.
//   - 127.0.0.32 answers SERVFAIL, 20ms later.
//   - 127.0.0.34 refuses, and answers NOTIMP for odd.test.
//   - 127.0.0.36 has nobody on port 53.
//
// api.vendor.test is asked for through a search list of five domains.
//
// It grades the --for report of a window around the plant: every (resolver,
// type, outcome) and its count, no other; the names; the retransmit and its
// gap; the search list; what is not observed. No address the resolvers
// answered with may be in the report or in any reading on the bus. This
// process asks 127.0.0.31 too, and none of it may count.
//
// Then a node-local cache beside its client, in one cgroup: each leg is a row.
// Then a ring of one page nobody reads: what it had no room for is counted.

const (
	dnsMark4   = "203.0.113.77"
	dnsMark6   = "2001:db8:5e1f::77"
	dnsReverse = "198.51.100.7"
	dnsDelay   = 20 * time.Millisecond
	dnsLate    = 5400 * time.Millisecond
	dnsLibWait = 3 * time.Second // the resolv.conf's timeout
)

const dnsResolvConf = "nameserver 127.0.0.31\n" +
	"search ns.svc.cluster.test svc.cluster.test cluster.test corp.example dept.example\n" +
	"options ndots:5 timeout:3 attempts:2\n"

// dnsServer is one planted resolver, on UDP and TCP.
type dnsServer struct {
	udp   *net.UDPConn
	tcp   net.Listener
	serve func(name string, qtype uint16, tcp bool) dnsReply
	wg    sync.WaitGroup
}

type dnsReply struct {
	rcode    byte
	records  bool // one, of the marker address
	truncate bool
	drop     bool
	after    time.Duration
	// Instead of the marker (#217): these addresses, behind an alias or not.
	addrs []string
	alias bool
	ttl   uint32
}

func startDNSServer(ip string, serve func(string, uint16, bool) dnsReply) (*dnsServer, error) {
	version := "4"
	if strings.Contains(ip, ":") {
		version = "6"
	}
	u, err := net.ListenUDP("udp"+version, &net.UDPAddr{IP: net.ParseIP(ip), Port: 53})
	if err != nil {
		return nil, err
	}
	t, err := net.Listen("tcp"+version, net.JoinHostPort(ip, "53"))
	if err != nil {
		u.Close()
		return nil, err
	}
	s := &dnsServer{udp: u, tcp: t, serve: serve}
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		b := make([]byte, 2048)
		for {
			n, from, err := u.ReadFromUDP(b)
			if err != nil {
				return
			}
			q := append([]byte(nil), b[:n]...)
			if r, after := s.answer(q, false); r != nil {
				time.AfterFunc(after, func() { _, _ = u.WriteToUDP(r, from) })
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		for {
			c, err := t.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					if r, _ := s.answer(q, true); r != nil {
						_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
					}
				}
			}()
		}
	}()
	return s, nil
}

func (s *dnsServer) close() {
	_ = s.udp.Close()
	_ = s.tcp.Close()
	s.wg.Wait()
}

func (s *dnsServer) answer(q []byte, tcp bool) ([]byte, time.Duration) {
	if len(q) < 17 {
		return nil, 0
	}
	name, i := "", 12
	for i < len(q) && q[i] != 0 {
		n := int(q[i])
		if i+1+n >= len(q) {
			return nil, 0
		}
		name += string(q[i+1:i+1+n]) + "."
		i += 1 + n
	}
	if i+5 > len(q) {
		return nil, 0
	}
	qtype := binary.BigEndian.Uint16(q[i+1:])
	how := s.serve(strings.TrimSuffix(name, "."), qtype, tcp)
	if how.drop {
		return nil, 0
	}
	r := append([]byte(nil), q[:i+5]...)
	r[2], r[3] = 0x81, 0x80|how.rcode
	if how.truncate {
		r[2] |= 2
	}
	copy(r[6:12], make([]byte, 6))
	if how.records {
		r[7] = 1
		addr := net.ParseIP(dnsMark4).To4()
		if qtype == 28 {
			addr = net.ParseIP(dnsMark6)
		}
		r = append(r, 0xc0, 12, 0, byte(qtype), 0, 1, 0, 0, 0, 1, 0, byte(len(addr)))
		r = append(r, addr...)
	}
	owner := uint16(12)
	if how.alias {
		r[7]++
		r = append(r, 0xc0, 12, 0, 5, 0, 1)
		r = binary.BigEndian.AppendUint32(r, how.ttl)
		owner = uint16(len(r) + 2)
		r = append(r, 0, 10, 4, 'e', 'd', 'g', 'e', 3, 'c', 'd', 'n', 0)
	}
	for _, a := range how.addrs {
		ip := net.ParseIP(a)
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		binary.BigEndian.PutUint16(r[6:], binary.BigEndian.Uint16(r[6:])+1)
		r = binary.BigEndian.AppendUint16(r, 0xc000|owner)
		r = append(r, 0, byte(qtype), 0, 1)
		r = binary.BigEndian.AppendUint32(r, how.ttl)
		r = append(append(r, 0, byte(len(ip))), ip...)
	}
	return r, how.after
}

// dnsTarget is testdata/dns.c, running.
type dnsTarget struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan string
}

func startDNSTarget(bin, dir string, cgroup *os.File) (*dnsTarget, error) {
	return startLineTarget(exec.Command(bin, filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "nsswitch.conf")), cgroup)
}

// startLineTarget starts a program that says "ready", and then "ok" to each line.
func startLineTarget(cmd *exec.Cmd, cgroup *os.File) (*dnsTarget, error) {
	cmd.Stderr = os.Stderr
	if cgroup != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgroup.Fd())}
	}
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	t := &dnsTarget{cmd: cmd, in: in, lines: make(chan string, 64)}
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			t.lines <- sc.Text()
		}
		close(t.lines)
	}()
	if err := t.wait("ready"); err != nil {
		t.stop()
		return nil, err
	}
	return t, nil
}

func (t *dnsTarget) wait(want string) error {
	select {
	case l, ok := <-t.lines:
		if !ok || l != want {
			return fmt.Errorf("the program said %q, want %q", l, want)
		}
		return nil
	case <-time.After(20 * time.Second):
		return fmt.Errorf("the program did not say %q within 20s", want)
	}
}

func (t *dnsTarget) do(line string) error {
	if _, err := fmt.Fprintln(t.in, line); err != nil {
		return err
	}
	if err := t.wait("ok"); err != nil {
		return fmt.Errorf("%s: %w", line, err)
	}
	return nil
}

func (t *dnsTarget) stop() {
	_ = t.in.Close()
	_ = t.cmd.Process.Kill()
	_ = t.cmd.Wait()
}

// dnsRows is a report's rows as "resolver type outcome[ detail]" → "count" or
// "count/search_path".
func dnsRows(d *pb.Dns) map[string]string {
	out := map[string]string{}
	for _, r := range d.GetRows() {
		k := strings.TrimSpace(fmt.Sprintf("%s %s %s %s", r.GetResolver(), r.GetQtype(),
			strings.ToLower(strings.TrimPrefix(r.GetOutcome().String(), "DNS_OUTCOME_")), r.GetDetail()))
		out[k] = fmt.Sprint(r.GetCount())
		if r.GetSearchPath() > 0 {
			out[k] += fmt.Sprintf("/%d", r.GetSearchPath())
		}
	}
	return out
}

func showMap(m map[string]string) string {
	var s []string
	for k, v := range m {
		s = append(s, k+"="+v)
	}
	sort.Strings(s)
	return strings.Join(s, ", ")
}

// mapDiff is what got has that want does not, and the reverse.
func mapDiff(got, want map[string]string) string {
	d := map[string]string{}
	for k, v := range got {
		if want[k] != v {
			d[k] = v + " for " + or(want[k], "none")
		}
	}
	for k, v := range want {
		if _, ok := got[k]; !ok {
			d[k] = "none for " + v
		}
	}
	if len(d) == 0 {
		return "the same"
	}
	return showMap(d)
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func dnsRow(d *pb.Dns, resolver string, o pb.DnsOutcome) *pb.DnsRow {
	for _, r := range d.GetRows() {
		if r.GetResolver() == resolver && r.GetOutcome() == o {
			return r
		}
	}
	return nil
}

func checkDNS(g *grader, _ int) {
	const axis = "dns"
	dir, err := os.MkdirTemp("", "ptop-selftest-dns-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "dns", dnsSource, []string{"-O1", "-g", "-pthread"})
	if err != nil {
		g.broken(axis, "build dns.c", err)
		return
	}
	for name, text := range map[string]string{"resolv.conf": dnsResolvConf, "nsswitch.conf": "hosts: dns\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			g.broken(axis, "write "+name, err)
			return
		}
	}

	var lost atomic.Bool
	servers := map[string]func(string, uint16, bool) dnsReply{
		"127.0.0.31": func(name string, qtype uint16, tcp bool) dnsReply {
			switch name {
			case "host.test", "api.vendor.test":
				return dnsReply{records: true}
			case "v4only.test":
				return dnsReply{records: qtype == 1}
			case "late.test":
				return dnsReply{records: true, after: dnsLate}
			case "lost.test":
				return dnsReply{records: true, drop: !lost.Swap(true)}
			case "big.test":
				return dnsReply{records: tcp, truncate: !tcp}
			}
			return dnsReply{rcode: 3}
		},
		"127.0.0.32": func(string, uint16, bool) dnsReply { return dnsReply{rcode: 2, after: dnsDelay} },
		"127.0.0.34": func(name string, _ uint16, _ bool) dnsReply {
			if name == "odd.test" {
				return dnsReply{rcode: 4}
			}
			return dnsReply{rcode: 5}
		},
	}
	for ip, serve := range servers {
		s, err := startDNSServer(ip, serve)
		if err != nil {
			g.broken(axis, "a resolver on "+ip, err)
			return
		}
		defer s.close()
	}
	dot, err := net.Listen("tcp4", "127.0.0.31:853")
	if err != nil {
		g.broken(axis, "a listener on port 853", err)
		return
	}
	defer dot.Close()
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); c.Close() }()
		}
	}()

	checkDNSWindow(g, axis, bin, dir)
	checkDNSLegs(g, axis, bin, dir)
	checkDNSRing(g, axis, bin, dir)
}

func checkDNSWindow(g *grader, axis, bin, dir string) {
	t, err := startDNSTarget(bin, dir, nil)
	if err != nil {
		g.broken(axis, "the target", err)
		return
	}
	defer t.stop()
	pid := t.cmd.Process.Pid
	var servfailWall time.Duration
	var bus strings.Builder
	r, err := dnsCapture(serve.TargetPID(pid), collector.SetConfig{PID: pid}, 9*time.Second, &bus, func() error {
		for _, line := range []string{
			"bg lookup 4 lost.test. 1",
			"bg late 127.0.0.31 late.test 8",
			"lookup 0 host.test. 5",
			"lookup 0 v4only.test. 3",
			"lookup 4 gone.test. 4",
			"lookup 0 api.vendor.test 2",
			"lookup 4 big.test. 1",
			"reverse " + dnsReverse,
			"send udp 127.0.0.31 udp.form.test 2",
			"send msg 127.0.0.31 msg.form.test 3",
			"send mmsg 127.0.0.31 mmsg.form.test 2",
			"send rw 127.0.0.31 rw.form.test 5",
			"send vec 127.0.0.31 vec.form.test 6",
			"send tcp 127.0.0.31 tcp.form.test 7",
			"send tcp2 127.0.0.31 tcp2.form.test 8",
			"send cut 127.0.0.31 cut.form.test 2",
			"send rw 127.0.0.34 no.test 2",
			"send rw 127.0.0.34 odd.test 1",
			"closed 127.0.0.36 closed.test",
			"dot 127.0.0.31 7",
		} {
			if err := t.do(line); err != nil {
				return err
			}
		}
		start := time.Now()
		if err := t.do("send udp 127.0.0.32 down.test 3"); err != nil {
			return err
		}
		servfailWall = time.Since(start)
		// Not the target: this process, of the same resolver.
		for range 6 {
			if err := dnsAsk("127.0.0.31", "elsewhere.test"); err != nil {
				return err
			}
		}
		return t.do("join")
	})
	if err != nil {
		g.broken(axis, "the window", err)
		return
	}
	d := r.GetDns().GetDns()
	if d == nil {
		g.broken(axis, "the window's report", errors.New("no dns section"))
		return
	}
	const auth = "127.0.0.31"
	nx := 4 + 2*5 + 2 + 3 + 4 + 5 + 6 + 7 + 8 // gone, the search list, the forms
	want := map[string]string{
		auth + " A answered":                     fmt.Sprint(5 + 3 + 2 + 1 + 1), // host, v4only, api, big over TCP, lost
		auth + " AAAA answered":                  fmt.Sprint(5 + 2),
		auth + " AAAA no_data":                   "3",
		auth + " A nxdomain":                     fmt.Sprintf("%d/10", nx),
		auth + " AAAA nxdomain":                  "10/10",
		auth + " A unread":                       "2", // cut
		auth + " PTR nxdomain":                   "1",
		auth + " A truncated":                    "1",
		auth + " A timeout":                      "2", // lost, late
		"127.0.0.32 A servfail":                  "3",
		"127.0.0.34 A refused":                   "2",
		"127.0.0.34 A other_error NOTIMP":        "1",
		"127.0.0.36 A socket_error ECONNREFUSED": "1",
	}
	got := dnsRows(d)
	g.check(axis, "every query, by resolver, type and what became of it, and no other", reflect.DeepEqual(got, want),
		showMap(want), mapDiff(got, want))
	var sum uint64
	for _, x := range d.GetRows() {
		sum += x.GetCount()
	}
	g.check(axis, "the queries are the rows, with nothing pending or untracked, and two answers said not to be read",
		d.GetQueries() == sum && d.GetPending()+d.GetUntracked()+d.GetUnmatched() == 0 && d.GetUnread() == 2,
		fmt.Sprintf("%d; 0, 0, 2, 0", sum), fmt.Sprintf("%d; pending %d, untracked %d, unread %d, unmatched %d", d.GetQueries(),
			d.GetPending(), d.GetUntracked(), d.GetUnread(), d.GetUnmatched()))
	g.check(axis, "the queries over TCP", d.GetTcpQueries() == 1+7+8+2, "18", fmt.Sprint(d.GetTcpQueries()))

	names := map[string]string{}
	for _, f := range d.GetFailures() {
		for _, n := range f.GetNames() {
			names[strings.ToLower(strings.TrimPrefix(f.GetOutcome().String(), "DNS_OUTCOME_"))+" "+n.GetName()] = fmt.Sprint(n.GetCount() - n.GetSearchPath())
		}
	}
	wantNames := map[string]string{"nxdomain gone.test": "4", "nxdomain *.in-addr.arpa": "1",
		"nxdomain udp.form.test": "2", "nxdomain msg.form.test": "3", "nxdomain mmsg.form.test": "4",
		"nxdomain rw.form.test": "5", "nxdomain vec.form.test": "6", "nxdomain tcp.form.test": "7", "nxdomain tcp2.form.test": "8",
		"servfail down.test": "3", "refused no.test": "2", "other_error odd.test": "1",
		"timeout lost.test": "1", "timeout late.test": "1", "socket_error closed.test": "1"}
	g.check(axis, "the names that failed, by kind, a search list's steps not among them", reflect.DeepEqual(names, wantNames),
		showMap(wantNames), mapDiff(names, wantNames))

	gap := time.Duration(d.GetRetransmitGapSumNs())
	var bucket uint64
	if len(d.GetRetransmitGaps()) > 21 {
		bucket = d.GetRetransmitGaps()[21]
	}
	g.check(axis, "the dropped query is sent again after the library's own timeout", d.GetRetransmits() == 1 && bucket == 1 && gap >= dnsLibWait && gap < dnsLibWait+time.Second,
		"1, 3s later, in [2.1, 4.2)s", fmt.Sprintf("%d, %v later, %d in that bucket", d.GetRetransmits(), gap.Round(time.Millisecond), bucket))
	g.check(axis, "an answer read past the wait is a late one", d.GetLateAnswers() == 1, "1", fmt.Sprint(d.GetLateAnswers()))
	search := map[string]string{}
	for _, s := range d.GetSearch() {
		five := uint64(0)
		if b := s.GetBuckets(); len(b) == collector.DNSSearchBuckets {
			five = b[4]
		}
		search[s.GetQtype()] = fmt.Sprintf("%d lookups, %d expansions, %d of five", s.GetLookups(), s.GetExpansions(), five)
	}
	wantSearch := map[string]string{"A": "2 lookups, 10 expansions, 2 of five", "AAAA": "2 lookups, 10 expansions, 2 of five"}
	g.check(axis, "a name found past a search list of five", reflect.DeepEqual(search, wantSearch), showMap(wantSearch), showMap(search))
	if row := dnsRow(d, "127.0.0.32", pb.DnsOutcome_DNS_OUTCOME_SERVFAIL); row != nil {
		lat := time.Duration(row.GetLatencySumNs())
		g.check(axis, "the latency is between the resolver's delay and the program's own clock",
			row.GetLatencyCount() == 3 && lat >= 3*dnsDelay && lat <= servfailWall,
			fmt.Sprintf("3 in %v to %v", 3*dnsDelay, servfailWall.Round(time.Millisecond)), fmt.Sprintf("%d in %v", row.GetLatencyCount(), lat.Round(time.Microsecond)))
	}
	g.check(axis, "writes to port 853 are said to be not observed", d.EncryptedSends != nil && d.GetEncryptedSends() == 7,
		"7", fmt.Sprint(d.GetEncryptedSends()))
	g.check(axis, "nothing lost", d.RingLost != nil && d.GetRingLost() == 0, "0", fmt.Sprint(d.GetRingLost()))

	js, _ := protojson.Marshal(r)
	all := string(js) + bus.String()
	var leaked []string
	for _, a := range []string{dnsMark4, dnsMark6, "2001:0db8", dnsReverse, "7.100.51.198", "elsewhere"} {
		if strings.Contains(all, a) {
			leaked = append(leaked, a)
		}
	}
	g.check(axis, "no address answered, nor one looked up, in the report or on the bus", len(leaked) == 0 && strings.Contains(all, "gone.test"),
		"none", fmt.Sprintf("%v in %d bytes", leaked, len(all)))
}

// dnsAsk is one lookup by this process.
func dnsAsk(ip, name string) error {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", ip+":53")
	}}
	_, err := r.LookupNetIP(context.Background(), "ip4", name+".")
	var de *net.DNSError
	if errors.As(err, &de) && de.IsNotFound {
		return nil
	}
	return fmt.Errorf("%s: %v, want no such host", name, err)
}

// dnsCapture is a --for window of the dns probe alone, with act run after its
// first reading. Every reading on the bus goes to bus.
func dnsCapture(target serve.Target, cfg collector.SetConfig, window time.Duration, bus *strings.Builder, act func() error) (*pb.CaptureReport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg.ListCap = report.CollectorListCap
	if cfg.Disable == nil {
		cfg.Disable = onlySubsystems(collector.SubsystemDNS)
	}
	feed := collector.StartFeed(ctx, cfg)
	defer feed.Stop()
	for _, p := range feed.Set.Probes() {
		if p.Name == collector.SubsystemDNS && p.State != collector.ProbeActive {
			return nil, fmt.Errorf("the dns probe is %s: %s", p.State, p.Detail)
		}
	}
	var (
		opened atomic.Bool
		first  = make(chan struct{})
		mu     sync.Mutex
		// Each axis has its own clock, and its first reading in the window is its
		// baseline: planted before it, a connection reads as an older one.
		waiting = map[string]bool{collector.SubsystemDNS: true}
	)
	for _, name := range []string{collector.SubsystemNetwork, collector.SubsystemResolver} {
		if !cfg.Disable[name] {
			waiting[name] = true
		}
	}
	read := func(name string) { // under mu
		if opened.Load() && waiting[name] {
			if delete(waiting, name); len(waiting) == 0 {
				close(first)
			}
		}
	}
	h := feed.Bus.AddHandler(func(v any) {
		mu.Lock()
		defer mu.Unlock()
		switch d := v.(type) {
		case collector.DNS:
			if bus != nil {
				b, _ := json.Marshal(d)
				bus.Write(b)
			}
			read(collector.SubsystemDNS)
		case collector.NetThroughputSample:
			read(collector.SubsystemNetwork)
		case collector.Resolver:
			read(collector.SubsystemResolver)
		}
	})
	defer feed.Bus.RemoveHandler(h)
	started, res := make(chan struct{}), make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, target, feed, nil, serve.CaptureOptions{
			For: window, TopN: report.MaxTopN, ListCap: report.CollectorListCap, Started: started,
		})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		return nil, x.err
	}
	opened.Store(true)
	select {
	case <-first:
	case <-time.After(3 * time.Second):
		return nil, errors.New("no reading within 3s of the window opening")
	}
	acted := act()
	x := <-res
	feed.Bus.RemoveHandler(h)
	mu.Lock()
	defer mu.Unlock()
	return x.r, errors.Join(x.err, acted)
}

// checkDNSLegs: a cache on the node, and its client, in one cgroup.
func checkDNSLegs(g *grader, axis, bin, dir string) {
	const claim = "with a node-local cache, the client's query and the cache's upstream are two rows"
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, claim, "no cgroup v2 hierarchy mounted at /sys/fs/cgroup")
		return
	}
	path := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-dns-%d", os.Getpid())
	if err := os.Mkdir(path, 0o755); err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer removeCgroups(path)
	cg, err := os.Open(path)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer cg.Close()
	cache, err := startDNSTarget(bin, dir, cg)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer cache.stop()
	client, err := startDNSTarget(bin, dir, cg)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer client.stop()
	r, err := dnsCapture(serve.TargetCgroup(path, 0), collector.SetConfig{Cgroup: path}, 3*time.Second, nil, func() error {
		if err := cache.do("cache 127.0.0.33 127.0.0.32"); err != nil {
			return err
		}
		return client.do("send udp 127.0.0.33 leg.test 3")
	})
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	want := map[string]string{"127.0.0.33 A servfail": "3", "127.0.0.32 A servfail": "3"}
	got := dnsRows(r.GetDns().GetDns())
	g.check(axis, claim, reflect.DeepEqual(got, want), showMap(want), showMap(got))
}

// checkDNSRing: 300 queries into a ring of one page, read once they are sent.
func checkDNSRing(g *grader, axis, bin, dir string) {
	const claim, planted = "a query the ring had no room for is counted", 300
	t, err := startDNSTarget(bin, dir, nil)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer t.stop()
	restore := bpf.ShrinkDNSRingForSelftest()
	tr, err := bpf.OpenDNSTracer(bpf.TargetPID(t.cmd.Process.Pid))
	restore()
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer tr.Close()
	if err := t.do(fmt.Sprintf("many 127.0.0.31 flood.test %d", planted)); err != nil {
		g.broken(axis, claim, err)
		return
	}
	var rec ringbuf.Record
	read := uint64(0)
	for {
		if err := tr.ReadRaw(&rec); errors.Is(err, bpf.ErrDNSIdle) {
			break
		} else if err != nil {
			g.broken(axis, claim, err)
			return
		}
		read++
	}
	c, err := tr.Counts()
	g.check(axis, claim, err == nil && c.RingLost > 0 && read+c.RingLost == planted,
		fmt.Sprintf("read + lost = %d", planted), fmt.Sprintf("%d + %d (%v)", read, c.RingLost, err))
}
