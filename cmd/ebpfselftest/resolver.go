//go:build linux && ebpf

package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── resolver: the names no answer on port 53 gave (#217) ───────────────────
//
// names.c again, with a hosts file of its own, against glibc and against
// Alpine's musl; and a Go program, this binary, in the same mount namespace.
// Each resolves and connects as told. The hosts file's names are on no wire, so
// only the resolver probe can have named their connections. A resolver in this
// process answers for names.test, the search domain.

const (
	resolverMany = 60 // addresses of one name: past the 48 nodes that are read
	resolverSlow = 300 * time.Millisecond
)

func resolverReply(name string, _ uint16, _ bool) dnsReply {
	switch name {
	case "web.names.test":
		return dnsReply{addrs: []string{"127.0.0.84"}, ttl: 60}
	case "other.names.test":
		return dnsReply{addrs: []string{"127.0.0.82"}, ttl: 60}
	case "slow.names.test":
		return dnsReply{addrs: []string{"127.0.0.89"}, ttl: 60, after: resolverSlow}
	}
	return dnsReply{rcode: 3}
}

// runDialer is the Go program: "dial <host:port>" connects and keeps it open,
// "many <n> <host:port>" dials n times while the collector stops the goroutine
// again and again, and wants every one refused.
func runDialer(spec string) {
	if spec != "dialer" {
		return
	}
	fmt.Println("ready")
	var kept []net.Conn
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if n, addr := 0, ""; strings.HasPrefix(sc.Text(), "many ") {
			if _, err := fmt.Sscanf(sc.Text(), "many %d %s", &n, &addr); err != nil {
				fmt.Println("err", err)
				continue
			}
			fmt.Println(dialRefused(n, addr))
			continue
		}
		c, err := net.Dial("tcp", strings.TrimPrefix(sc.Text(), "dial "))
		if err != nil {
			fmt.Println("err", err)
			continue
		}
		kept = append(kept, c)
		fmt.Println("ok")
	}
	for _, c := range kept { // open until here
		_ = c.Close()
	}
	os.Exit(0)
}

func dialRefused(n int, addr string) string {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			default:
				runtime.GC()
			}
		}
	}()
	defer func() { close(quit); <-done }()
	for range n {
		if c, err := net.Dial("tcp", addr); !errors.Is(err, syscall.ECONNREFUSED) {
			if err == nil {
				_ = c.Close()
			}
			return fmt.Sprintf("err dialled %s: %v, not refused", addr, err)
		}
	}
	return "ok"
}

// resolverPlant is one program's round.
type resolverPlant struct {
	how      string
	start    func() (*dnsTarget, error)
	steps    []string // %d is the port listened on
	want     map[string]string
	names    map[string]string // calls, failed
	lookups  int               // -1: not watched
	failures map[string]string
	dials    int           // -1: not watched
	slow     time.Duration // the least the calls took
}

func checkResolver(g *grader, _ int) {
	const axis = "resolver"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	dir, err := os.MkdirTemp("", "ptop-selftest-resolver-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	hosts := "127.0.0.81 filed.hosts.test\n127.0.0.82 both.hosts.test\n127.0.0.85 kid.hosts.test\n127.0.0.87 after.hosts.test\n::1 six.hosts.test\n"
	for i := 1; i <= resolverMany; i++ {
		hosts += fmt.Sprintf("127.2.0.%d many.hosts.test\n", i)
	}
	for name, text := range map[string]string{
		"resolv.conf":   "nameserver " + namesServer + "\nsearch names.test\n",
		"nsswitch.conf": "hosts: files dns\n",
		"hosts":         hosts,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			broken("write "+name, err)
			return
		}
	}
	bin, err := buildC(dir, "names", namesSource, []string{"-O1", "-g"})
	if err != nil {
		broken("build names.c", err)
		return
	}
	s, err := startDNSServer(namesServer, resolverReply)
	if err != nil {
		broken("a resolver on "+namesServer, err)
		return
	}
	defer s.close()
	ln, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		broken("a listener", err)
		return
	}
	defer ln.Close()
	go func() {
		for {
			if _, err := ln.Accept(); err != nil {
				return
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	conf := []string{filepath.Join(dir, "resolv.conf"), filepath.Join(dir, "nsswitch.conf"), filepath.Join(dir, "hosts")}
	glibc := func() (*dnsTarget, error) { return startLineTarget(exec.Command(bin, conf...), nil) }
	goProgram := func() (*dnsTarget, error) {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(bin, append(append([]string{}, conf...), self)...)
		cmd.Env = append(os.Environ(), peerEnv+"=dialer")
		return startLineTarget(cmd, nil)
	}

	libc := resolverPlant{how: "glibc", start: glibc,
		steps: []string{
			"lookup 4 filed.hosts.test", "connect 4 127.0.0.81 %d",
			"lookup 4 both.hosts.test", "lookup 4 other.names.test", "connect 4 127.0.0.82 %d",
			"lookup 4 web", "connect 4 127.0.0.84 %d",
			"any six.hosts.test", "connect 6 ::1 %d",
			"forked 4 kid.hosts.test", "connect 4 127.0.0.85 %d",
			"lookup 4 127.0.0.86", "connect 4 127.0.0.86 %d",
			"connect 4 127.0.0.87 %d", "lookup 4 after.hosts.test",
			"fails nobody.hosts.test", "fails nobody.hosts.test", "fails nobody.hosts.test",
			"lookup 4 slow.names.test",
			"any many.hosts.test", "connect 4 127.2.0.1 %d", "connect 4 127.0.0.88 %d",
		},
		want: map[string]string{
			"127.0.0.81": "resolved filed.hosts.test",
			"127.0.0.82": "ambiguous other.names.test,both.hosts.test",
			"127.0.0.84": "resolved web.names.test", // asked for as web
			"::1":        "resolved six.hosts.test",
			"127.0.0.85": "unresolved", // resolved by another process
			"127.0.0.86": "unresolved", // asked for by its number
			"127.0.0.87": "unresolved", // resolved after it
			"127.2.0.1":  "resolved many.hosts.test",
			"127.0.0.88": "unspecified", // it can have been among those not read
		},
		names: map[string]string{"filed.hosts.test": "1 0", "both.hosts.test": "1 0", "other.names.test": "1 0", "web": "1 0",
			"six.hosts.test": "1 0", "after.hosts.test": "1 0", "nobody.hosts.test": "3 3", "slow.names.test": "1 0", "many.hosts.test": "1 0"},
		lookups: 11, failures: map[string]string{"EAI_NONAME": "3"}, dials: -1, slow: resolverSlow,
	}
	musl := libc
	musl.how = "musl"
	plants := []resolverPlant{libc}
	if loader, err := alpineMusl(); err != nil {
		broken("Alpine's musl loader", err)
	} else if mbin, err := buildMusl(dir, "namesmusl", namesSource); err != nil {
		broken("building the planted program against musl", err)
	} else {
		musl.start = func() (*dnsTarget, error) {
			return startLineTarget(exec.Command(loader, append([]string{mbin}, conf...)...), nil)
		}
		plants = append(plants, musl)
	}
	// Built with cgo, as this binary usually is, the Go program maps a libc too,
	// which it never asks.
	goLookups := -1
	if maps, err := os.ReadFile("/proc/self/maps"); err == nil && strings.Contains(string(maps), "/libc.so") {
		goLookups = 0
	}
	goPlant := resolverPlant{how: "Go", start: goProgram,
		steps: []string{"dial filed.hosts.test:%d", "dial web:%d", "dial [six.hosts.test]:%d", "dial 127.0.0.86:%d"},
		want: map[string]string{"127.0.0.81": "resolved filed.hosts.test", "127.0.0.84": "resolved web.names.test",
			"::1": "resolved six.hosts.test", "127.0.0.86": "unresolved"},
		names:   map[string]string{"filed.hosts.test": "1 0", "web": "1 0", "six.hosts.test": "1 0"},
		lookups: goLookups, dials: 3,
	}
	plants = append(plants, goPlant)
	for _, p := range plants {
		resolverRound(g, axis, p, port)
	}
	resolverRing(g, axis, glibc, port)
	resolverMislaid(g, axis, goProgram, port)
	resolverStopped(g, axis, goProgram)
	resolverStatic(g, axis, dir)
}

// resolverConns is each connection's name, by its peer.
func resolverConns(r *pb.CaptureReport) map[string]string {
	got := map[string]string{}
	for _, c := range r.GetNetwork().GetConns() {
		ip, _, _ := net.SplitHostPort(c.GetRemote())
		if ip = strings.TrimPrefix(ip, "::ffff:"); ip == namesServer {
			continue
		}
		state := strings.ToLower(strings.TrimPrefix(c.GetNameState().String(), "CONN_NAME_STATE_"))
		got[ip] = strings.TrimSpace(state + " " + strings.Join(c.GetNames(), ","))
	}
	return got
}

func resolverWindow(start func() (*dnsTarget, error), window time.Duration, act func(*dnsTarget) error) (*pb.CaptureReport, error) {
	t, err := start()
	if err != nil {
		return nil, err
	}
	defer t.stop()
	pid := t.cmd.Process.Pid
	return dnsCapture(serve.TargetPID(pid), collector.SetConfig{PID: pid,
		Disable: onlySubsystems(collector.SubsystemDNS, collector.SubsystemNetwork, collector.SubsystemResolver)},
		window, nil, func() error { return act(t) })
}

func resolverRound(g *grader, axis string, p resolverPlant, port int) {
	var slow time.Duration
	r, err := resolverWindow(p.start, 5*time.Second, func(t *dnsTarget) error {
		for _, l := range p.steps {
			if strings.Contains(l, "%d") {
				l = fmt.Sprintf(l, port)
			}
			at := time.Now()
			if err := t.do(l); err != nil {
				return err
			}
			if !strings.HasPrefix(l, "connect") {
				slow += time.Since(at)
			}
		}
		return nil
	})
	if err != nil {
		g.broken(axis, p.how+": the window", err)
		return
	}
	got := resolverConns(r)
	g.check(axis, p.how+", each connection's name, and what is known of it", reflect.DeepEqual(got, p.want), showMap(p.want), mapDiff(got, p.want))

	res := r.GetResolver().GetResolver()
	if res == nil {
		g.broken(axis, p.how+": the report's resolver section", errors.New("none"))
		return
	}
	names := map[string]string{}
	for _, n := range res.GetNames() {
		names[n.GetName()] = fmt.Sprintf("%d %d", n.GetCount(), n.GetFailed())
	}
	g.check(axis, p.how+", each name asked for, its calls and those that failed", reflect.DeepEqual(names, p.names), showMap(p.names), mapDiff(names, p.names))

	failures := map[string]string{}
	for _, f := range res.GetLookups().GetFailures() {
		failures[f.GetCode()] = fmt.Sprint(f.GetCount())
	}
	count := func(known bool, n uint64) string {
		if !known {
			return "not watched"
		}
		return fmt.Sprint(n)
	}
	want := fmt.Sprintf("getaddrinfo %s, failed %s, dials %s, 0 unread, 0 lost", count(p.lookups >= 0, uint64(p.lookups)), showMap(p.failures), count(p.dials >= 0, uint64(p.dials)))
	have := fmt.Sprintf("getaddrinfo %s, failed %s, dials %s, %d unread, %d lost", count(res.GetLookups() != nil, res.GetLookups().GetCalls()), showMap(failures),
		count(res.GetDials() != nil, res.GetDials().GetCount()), res.GetUnread(), res.GetRingLost()+res.GetDials().GetUnknown())
	g.check(axis, p.how+", the calls", want == have, want, have)
	if p.slow > 0 {
		took := time.Duration(res.GetLookups().GetSumNs())
		g.check(axis, p.how+", the time in them", took >= p.slow && took <= slow,
			fmt.Sprintf("%v to %v, by this process's clock", p.slow, slow.Round(time.Microsecond)), took.Round(time.Microsecond).String())
	}
}

// resolverRing: lookups into a ring of one page, whose reader is asleep.
func resolverRing(g *grader, axis string, start func() (*dnsTarget, error), port int) {
	const claim, planted = "a lookup the ring had no room for is counted, and no connection after it is said to be unresolved", 64
	defer bpf.ShrinkResolverRingForSelftest()()
	r, err := resolverWindow(start, 4*time.Second, func(t *dnsTarget) error {
		for _, l := range []string{fmt.Sprintf("connect 4 127.0.0.85 %d", port), fmt.Sprintf("times %d filed.hosts.test", planted),
			fmt.Sprintf("connect 4 127.0.0.86 %d", port)} {
			if err := t.do(l); err != nil {
				return err
			}
			time.Sleep(300 * time.Millisecond)
		}
		return nil
	})
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	want, got := map[string]string{"127.0.0.85": "unresolved", "127.0.0.86": "unspecified"}, resolverConns(r)
	res := r.GetResolver().GetResolver()
	read, lost := res.GetLookups().GetCalls(), res.GetRingLost()
	g.check(axis, claim, reflect.DeepEqual(got, want) && lost > 0 && read+lost == planted,
		fmt.Sprintf("%s, %d calls, some lost", showMap(want), planted), fmt.Sprintf("%s, %d read and %d lost", showMap(got), read, lost))
}

// resolverMislaid: a Go program whose dialer is not where ptop looks for it.
func resolverMislaid(g *grader, axis string, start func() (*dnsTarget, error), port int) {
	const claim = "a Go dialer laid out another way is counted, and its connection is not said to be unresolved"
	defer bpf.MislayGoDialerForSelftest()()
	r, err := resolverWindow(start, 4*time.Second, func(t *dnsTarget) error {
		return t.do(fmt.Sprintf("dial filed.hosts.test:%d", port))
	})
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	d := r.GetResolver().GetResolver().GetDials()
	want, got := "127.0.0.81=unspecified, 0 dials, 1 unknown", fmt.Sprintf("%s, %d dials, %d unknown", showMap(resolverConns(r)), d.GetCount(), d.GetUnknown())
	g.check(axis, claim, got == want, want, got)
}

// resolverStopped: the runtime stops a goroutine where a function checks its
// stack, and then begins the function again. One dial is still one.
func resolverStopped(g *grader, axis string, start func() (*dnsTarget, error)) {
	const claim, planted = "Go, dials under a collector that never rests count once each", 5000
	r, err := resolverWindow(start, 10*time.Second, func(t *dnsTarget) error {
		return t.do(fmt.Sprintf("many %d filed.hosts.test:1", planted))
	})
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	res := r.GetResolver().GetResolver()
	d := res.GetDials()
	read, lost := d.GetCount(), res.GetRingLost()
	g.check(axis, claim, read > 0 && read+lost == planted && d.GetUnknown() == 0, fmt.Sprintf("%d, read or lost, 0 unknown", planted),
		fmt.Sprintf("%d read and %d lost, %d unknown", read, lost, d.GetUnknown()))
}

// resolverStatic: a program with no libc mapped has nothing to watch.
func resolverStatic(g *grader, axis, dir string) {
	const claim = "a static program is unsupported"
	bin, err := buildC(dir, "static", []byte("#include <stdio.h>\nint main(void) { puts(\"ready\"); fflush(stdout); return getchar(); }\n"), []string{"-static"})
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	t, err := startLineTarget(exec.Command(bin), nil)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer t.stop()
	s := collector.NewSet(collector.SetConfig{PID: t.cmd.Process.Pid, Disable: allBut(collector.SubsystemResolver)})
	defer s.Stop()
	for _, p := range s.Probes() {
		if p.Name == collector.SubsystemResolver {
			g.check(axis, claim, p.State == collector.ProbeUnsupported, string(collector.ProbeUnsupported), fmt.Sprintf("%s: %s", p.State, p.Detail))
		}
	}
}
