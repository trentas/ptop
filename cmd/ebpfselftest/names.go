//go:build linux && ebpf

package main

import (
	_ "embed"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/names.c
var namesSource []byte

// ─── names: which name a connection is for, and what a zone is asked (#217) ──
//
// A resolver in this process gives each planted name an address of 127.0.0.0/8
// of its own, where this process listens. A glibc program resolves and connects
// as it is told, and each connection's name is graded in the --for report of a
// window around it.
//
// Every address is one connection, so the report is a map from address to name.
// Then the same program asks for 300 names of a tunnel's zone, each once, and
// 300 times for 20 hashed names of a CDN's.
//
// It runs twice: named by its pid, and in a cgroup, where the child that
// resolves for its parent is the target too.

const (
	namesServer  = "127.0.0.41"
	namesGrace   = time.Second // of a name past its time to live
	namesQueries = 300
	namesHashed  = 20
	namesBig     = 90 // addresses of one answer: 1440 bytes, past the 1024 that are read
)

func namesReply(name string, qtype uint16, tcp bool) dnsReply {
	host, zone, _ := strings.Cut(name, ".")
	if zone != "names.test" {
		return dnsReply{addrs: []string{"127.9.9.9"}, ttl: 60}
	}
	r := dnsReply{ttl: 60}
	switch host {
	case "short":
		r.ttl = 1
	case "zero":
		r.ttl = 0
	case "alias":
		r.alias = true
	case "big":
		if !tcp {
			return dnsReply{truncate: true}
		}
		for i := 1; i <= namesBig; i++ {
			r.addrs = append(r.addrs, fmt.Sprintf("127.1.0.%d", i))
		}
		return r
	}
	addr, ok := map[string]string{"old": "127.0.0.61", "one": "127.0.0.62", "first": "127.0.0.63", "second": "127.0.0.63",
		"alias": "127.0.0.64", "after": "127.0.0.65", "short": "127.0.0.67", "mapped": "127.0.0.68", "zero": "127.0.0.69",
		"down": "127.0.0.70", "kid": "127.0.0.72", "again": "127.0.0.73", "six": "::1"}[host]
	if !ok || strings.Contains(addr, ":") != (qtype == 28) {
		return dnsReply{rcode: 3}
	}
	r.addrs = []string{addr}
	return r
}

func checkNames(g *grader, _ int) {
	const axis = "names"
	dir, err := os.MkdirTemp("", "ptop-selftest-names-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "names", namesSource, []string{"-O1", "-g"})
	if err != nil {
		g.broken(axis, "build names.c", err)
		return
	}
	for name, text := range map[string]string{"resolv.conf": "nameserver " + namesServer + "\n", "nsswitch.conf": "hosts: dns\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			g.broken(axis, "write "+name, err)
			return
		}
	}
	s, err := startDNSServer(namesServer, namesReply)
	if err != nil {
		g.broken(axis, "a resolver on "+namesServer, err)
		return
	}
	defer s.close()
	defer collector.ConnNameGraceForSelftest(namesGrace)()

	namesRound(g, "by pid", bin, dir, nil, "")
	namesLost(g, bin, dir)
	path := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-names-%d", os.Getpid())
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "by cgroup", "no cgroup v2 hierarchy mounted at /sys/fs/cgroup")
		return
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		g.broken(axis, "by cgroup", err)
		return
	}
	defer removeCgroups(path)
	cg, err := os.Open(path)
	if err != nil {
		g.broken(axis, "by cgroup", err)
		return
	}
	defer cg.Close()
	namesRound(g, "by cgroup", bin, dir, cg, path)
}

// nameOf is a connection's name as the grader writes it: "resolved one".
func nameOf(state pb.ConnNameState, names []string) string {
	short := strings.ToLower(strings.TrimPrefix(state.String(), "CONN_NAME_STATE_"))
	for i, n := range names {
		names[i] = strings.TrimSuffix(n, ".names.test")
	}
	return strings.TrimSpace(short + " " + strings.Join(names, ","))
}

func namesRound(g *grader, how, bin, dir string, cg *os.File, path string) {
	const axis = "names"
	broken := func(what string, err error) { g.broken(axis, how+": "+what, err) }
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
	free, err := net.Listen("tcp4", "127.0.0.1:0") // a port nobody listens on, once closed
	if err != nil {
		broken("a free port", err)
		return
	}
	closed := free.Addr().(*net.TCPAddr).Port
	free.Close()

	t, err := startDNSTarget(bin, dir, cg)
	if err != nil {
		broken("the target", err)
		return
	}
	defer t.stop()
	for _, l := range []string{"lookup 4 old.names.test", fmt.Sprintf("connect 4 127.0.0.61 %d", port)} {
		if err := t.do(l); err != nil {
			broken("a connection from before the capture", err)
			return
		}
	}

	target, cfg := serve.TargetPID(t.cmd.Process.Pid), collector.SetConfig{PID: t.cmd.Process.Pid}
	if cg != nil {
		target, cfg = serve.TargetCgroup(path, 0), collector.SetConfig{Cgroup: path}
	}
	cfg.Disable = onlySubsystems(collector.SubsystemDNS, collector.SubsystemNetwork)

	var tunnel, hashed []string
	for i := range namesQueries {
		var l [3]string
		for j := range l {
			b := make([]byte, 60)
			for k := range b {
				b[k] = "abcdefghijklmnopqrstuvwxyz234567"[rand.IntN(32)]
			}
			l[j] = string(b)
		}
		tunnel = append(tunnel, fmt.Sprintf("%s.%s.%s.tun.example", l[0], l[1], l[2]))
		if i < namesHashed {
			hashed = append(hashed, fmt.Sprintf("%016x.cdn.example", rand.Uint64()))
		}
	}
	conn := func(v int, ip string) string { return fmt.Sprintf("connect %d %s %d", v, ip, port) }
	r, err := dnsCapture(target, cfg, 7*time.Second, nil, func() error {
		steps := []string{
			"lookup 4 one.names.test", conn(4, "127.0.0.62"),
			"lookup 4 first.names.test", "lookup 4 second.names.test", conn(4, "127.0.0.63"),
			"lookup 4 alias.names.test", conn(4, "127.0.0.64"),
			conn(4, "127.0.0.65"), "lookup 4 after.names.test",
			conn(4, "127.0.0.66"),
			"lookup 4 mapped.names.test", conn(6, "::ffff:127.0.0.68"),
			"lookup 4 zero.names.test", conn(4, "127.0.0.69"),
			"lookup 6 six.names.test", conn(6, "::1"),
			"lookup 4 down.names.test", fmt.Sprintf("refused 127.0.0.70 %d", closed),
			fmt.Sprintf("refused 127.0.0.71 %d", closed),
			"forked 4 kid.names.test", conn(4, "127.0.0.72"),
			"lookup 4 again.names.test", conn(4, "127.0.0.73"), "lookup 4 again.names.test",
			"lookup 4 short.names.test",
		}
		for i := range namesQueries {
			steps = append(steps, "raw "+namesServer+" "+tunnel[i], "raw "+namesServer+" "+hashed[i%namesHashed])
		}
		for _, l := range steps {
			if err := t.do(l); err != nil {
				return err
			}
		}
		time.Sleep(namesGrace + 300*time.Millisecond)
		for _, l := range []string{conn(4, "127.0.0.67"), "lookup 4 big.names.test", conn(4, "127.1.0.1"),
			conn(4, fmt.Sprintf("127.1.0.%d", namesBig))} {
			if err := t.do(l); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		broken("the window", err)
		return
	}

	want := map[string]string{
		"127.0.0.61":                        "unspecified", // from before the capture
		"127.0.0.62":                        "resolved one",
		"127.0.0.63":                        "ambiguous second,first",
		"127.0.0.64":                        "resolved alias",
		"127.0.0.65":                        "unresolved", // resolved after it
		"127.0.0.66":                        "unresolved",
		"127.0.0.67":                        "expired short",
		"127.0.0.68":                        "resolved mapped",
		"127.0.0.69":                        "resolved zero",
		"127.0.0.72":                        "unresolved",     // resolved by another process
		"127.0.0.73":                        "resolved again", // and resolved once more after it
		"::1":                               "resolved six",
		"127.1.0.1":                         "resolved big",
		fmt.Sprintf("127.1.0.%d", namesBig): "unspecified", // past what was read of the answer
	}
	if cg != nil {
		delete(want, "127.0.0.61") // a cgroup's connections are not seeded from /proc
	}
	got := map[string]string{}
	for _, c := range r.GetNetwork().GetConns() {
		ip, _, _ := net.SplitHostPort(c.GetRemote())
		if ip == namesServer {
			continue // the UDP socket of a query under way
		}
		got[strings.TrimPrefix(ip, "::ffff:")] = nameOf(c.GetNameState(), c.GetNames())
	}
	g.check(axis, how+", each connection's name, and what is known of it", reflect.DeepEqual(got, want), showMap(want), mapDiff(got, want))

	wantErr := map[string]string{"127.0.0.70": "resolved down", "127.0.0.71": "unresolved"}
	gotErr := map[string]string{}
	for _, e := range r.GetNetwork().GetErrorCounts() {
		ip, _, _ := net.SplitHostPort(e.GetRemote())
		gotErr[ip] = nameOf(e.GetNameState(), e.GetNames())
	}
	g.check(axis, how+", a refused connect's name", reflect.DeepEqual(gotErr, wantErr), showMap(wantErr), showMap(gotErr))

	peers := map[string]string{}
	for _, p := range r.GetNetwork().GetPeerHealth() {
		if p.GetPeer() == "127.0.0.63" || p.GetPeer() == "127.0.0.66" {
			peers[p.GetPeer()] = fmt.Sprintf("%d %s", p.GetTotalNames(), strings.Join(p.GetNames(), ","))
		}
	}
	wantPeers := map[string]string{"127.0.0.63": "2 first.names.test,second.names.test", "127.0.0.66": "0 "}
	g.check(axis, how+", a peer has every name its address was resolved from", reflect.DeepEqual(peers, wantPeers), showMap(wantPeers), showMap(peers))

	d := r.GetDns().GetDns()
	if d == nil {
		broken("the report's dns section", errors.New("none"))
		return
	}
	zones := map[string]*pb.DnsZone{}
	for _, z := range d.GetZones() {
		zones[z.GetZone()] = z
	}
	for _, z := range []struct {
		zone  string
		names []string
	}{{"tun.example", tunnel}, {"cdn.example", hashed}} {
		var length, entropy float64
		for _, n := range z.names {
			sub := strings.TrimSuffix(n, "."+z.zone)
			length += float64(len(sub)) / float64(len(z.names))
			entropy += plantedEntropy(strings.ReplaceAll(sub, ".", "")) / float64(len(z.names))
		}
		x := zones[z.zone]
		var mean float64
		if x.GetNewNames() > 0 {
			mean = float64(x.GetEntropyMillibits()) / 1000 / float64(x.GetNewNames())
		}
		ok := x.GetQueries() == namesQueries && x.GetNewNames() == uint64(len(z.names)) &&
			x.GetSubdomainBytes() == uint64(math.Round(length*namesQueries)) && math.Abs(mean-entropy) < 0.01
		g.check(axis, how+", what "+z.zone+" was asked", ok,
			fmt.Sprintf("%d queries, %d new names, %.0f bytes, %.2f bits a character", namesQueries, len(z.names), length*namesQueries, entropy),
			fmt.Sprintf("%d, %d, %d, %.2f", x.GetQueries(), x.GetNewNames(), x.GetSubdomainBytes(), mean))
	}
	asked := map[string]uint64{}
	for _, n := range d.GetNames() {
		asked[n.GetName()] = n.GetCount()
	}
	exact := 0
	for _, n := range hashed {
		if asked[n] == namesQueries/namesHashed {
			exact++
		}
	}
	g.check(axis, how+", the names asked for most are listed, each with its count", exact == namesHashed,
		fmt.Sprintf("%d names, %d times each", namesHashed, namesQueries/namesHashed), fmt.Sprintf("%d of them", exact))
}

// namesLost: an answer the ring had no room for may have named any connection
// after it, and none before it.
func namesLost(g *grader, bin, dir string) {
	const axis, claim = "names", "a connection after a lost answer is not said to be unresolved"
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	t, err := startDNSTarget(bin, dir, nil)
	if err != nil {
		g.broken(axis, claim, err)
		return
	}
	defer t.stop()
	defer bpf.ShrinkDNSRingForSelftest()()
	pid := t.cmd.Process.Pid
	r, err := dnsCapture(serve.TargetPID(pid), collector.SetConfig{PID: pid,
		Disable: onlySubsystems(collector.SubsystemDNS, collector.SubsystemNetwork)}, 3*time.Second, nil, func() error {
		for _, l := range []string{fmt.Sprintf("connect 4 127.0.0.65 %d", port), "burst " + namesServer + " burst.example 64",
			fmt.Sprintf("connect 4 127.0.0.66 %d", port)} {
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
	want, got := map[string]string{"127.0.0.65": "unresolved", "127.0.0.66": "unspecified"}, map[string]string{}
	for _, c := range r.GetNetwork().GetConns() {
		ip, _, _ := net.SplitHostPort(c.GetRemote())
		if ip != namesServer {
			got[ip] = nameOf(c.GetNameState(), c.GetNames())
		}
	}
	lost := r.GetDns().GetDns().GetRingLost()
	g.check(axis, claim, lost > 0 && reflect.DeepEqual(got, want), showMap(want)+", some lost", fmt.Sprintf("%s, %d lost", showMap(got), lost))
}

// plantedEntropy is Shannon's over the characters, written apart from the
// collector's.
func plantedEntropy(s string) float64 {
	h := math.Log2(float64(len(s)))
	for _, c := range "abcdefghijklmnopqrstuvwxyz0123456789" {
		if n := float64(strings.Count(s, string(c))); n > 0 {
			h -= n * math.Log2(n) / float64(len(s))
		}
	}
	return h
}
