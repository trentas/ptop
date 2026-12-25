//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/tlsverify.c
var tlsVerifySource []byte

// ─── Does a TLS client verify who answers? (#215) ───────────────────────────
//
// An OpenSSL program and a Go one connect to TLS servers of this process, each
// handshake begun with one setting, in a function of its own. The report has to
// say of each server what the library was told, how many times, and from which
// function. The count of each is what the server's own library says it finished.
//
// The OpenSSL program: any certificate taken; any taken from two places, one of
// which asks for the verdict; verified; verified and refused; a callback of its own; a
// socket that does not block, one handshake in several calls; through memory,
// where the handshake has no peer and its socket no handshake; made by SSL_write,
// which is not read; and callers of its own listener, with a socket and
// through memory, which are no client's.
//
// The Go program: any certificate, verified, any with a check of its own, verified
// with one besides, and any through net/http, whose handshake is on a goroutine
// with no function of the program's.
//
// Then the targets it has nothing to say of: one with no TLS library, one with the
// tlsmeta probe off, and the Go program on a kernel that cannot tell a goroutine.

const tlsVerifyGoPeer = "tlsverifygo:"

type tlsVerifyPlant struct {
	how      string // the function that begins it
	n        int
	row      string // checked, custom, asked: as the report has it
	site     string // "": the row lists none; "-": one that names no function
	sameAs   string // plants on the server of an earlier one
	server   *tlsMetaServer
	finished bool // the server's library finished it too
}

// The Go program's plants, each in its own function.
//
//go:noinline
func goTakeAny(addr string, cfg *tls.Config) error {
	cfg.InsecureSkipVerify = true
	return tlsVerifyDone(tls.Dial("tcp4", addr, cfg))
}

//go:noinline
func goVerify(addr string, cfg *tls.Config) error { return tlsVerifyDone(tls.Dial("tcp4", addr, cfg)) }

//go:noinline
func goCheckItself(addr string, cfg *tls.Config) error {
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(tls.ConnectionState) error { return nil }
	return tlsVerifyDone(tls.Dial("tcp4", addr, cfg))
}

//go:noinline
func goCheckBesides(addr string, cfg *tls.Config) error {
	cfg.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error { return nil }
	return tlsVerifyDone(tls.Dial("tcp4", addr, cfg))
}

// The server speaks no HTTP: the request fails, after the handshake.
//
//go:noinline
func goByHTTP(addr string, cfg *tls.Config) error {
	cfg.InsecureSkipVerify = true
	tr := &http.Transport{TLSClientConfig: cfg}
	defer tr.CloseIdleConnections()
	r, err := (&http.Client{Transport: tr, Timeout: 200 * time.Millisecond}).Get("https://" + addr + "/")
	if err == nil {
		r.Body.Close()
		return errors.New("an answer from a server that speaks no HTTP")
	}
	return nil
}

func tlsVerifyDone(c *tls.Conn, err error) error {
	if err == nil {
		err = c.Close()
	}
	return err
}

// runTLSVerifyGo is the Go program: "<how> <addr> <sni> <n>" a line, and the CA's
// file in the environment.
func runTLSVerifyGo() {
	ca, err := os.ReadFile(os.Getenv("PTOP_SELFTEST_CA"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		fmt.Println("no CA:", err)
		os.Exit(1)
	}
	how := map[string]func(string, *tls.Config) error{"goTakeAny": goTakeAny, "goVerify": goVerify,
		"goCheckItself": goCheckItself, "goCheckBesides": goCheckBesides, "goByHTTP": goByHTTP}
	for sc := bufio.NewScanner(os.Stdin); sc.Scan(); {
		var f, addr, sni string
		var n int
		if _, err := fmt.Sscan(sc.Text(), &f, &addr, &sni, &n); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		for range n {
			if err := how[f](addr, &tls.Config{ServerName: sni, RootCAs: roots}); err != nil {
				fmt.Println(f, err)
				os.Exit(1)
			}
		}
		fmt.Println("ok")
	}
	os.Exit(0)
}

// tlsVerifyRow is a row as the case compares them.
func tlsVerifyRow(r *pb.TlsVerificationRow) string {
	s := fmt.Sprintf("%s ×%d %s", r.GetSni(), r.GetCount(), strings.ToLower(strings.TrimPrefix(r.GetLibrary().String(), "TLS_LIBRARY_")))
	if r.GetChecked() {
		s += ", checked"
	} else {
		s += ", takes any"
	}
	if r.GetCustomCheck() {
		s += ", its own check"
	}
	if r.GetResultRead() > 0 {
		s += fmt.Sprintf(", verdict read ×%d", r.GetResultRead())
	}
	if r.GetRemote() == "" {
		s += ", no peer"
	}
	return s
}

// tlsVerifySites is a row's sites: their functions, and how many of each.
func tlsVerifySites(r *pb.TlsVerificationRow) string {
	var out []string
	for _, s := range r.GetSites() {
		name := "-"
		if s.GetCallSite() != nil {
			name = strings.TrimPrefix(s.GetCallSite().GetFunc(), "main.")
		}
		if s.GetStackEnd() != pb.StackEnd_STACK_END_COMPLETE {
			name += " (" + s.GetStackEnd().String() + ")"
		}
		out = append(out, fmt.Sprintf("%s×%d", name, s.GetCount()))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func tlsVerifyProbe(r *pb.CaptureReport) (state, detail, attach string) {
	for _, p := range r.GetTarget().GetProbes() {
		if p.GetName() == collector.SubsystemTLSVerify {
			return strings.ToLower(strings.TrimPrefix(p.GetState().String(), "PROBE_STATE_")), p.GetDetail(), p.GetAttach()
		}
	}
	return "not there", "", ""
}

func checkTLSVerify(g *grader, _ int) {
	const axis = "tlsverify"
	dir, err := os.MkdirTemp("", "ptop-selftest-tlsverify-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildCLinked(dir, "tlsverify", tlsVerifySource, []string{"-O1", "-g"}, []string{"-lssl", "-lcrypto"})
	if err != nil {
		g.broken(axis, "build the OpenSSL program (libssl-dev?)", err)
		return
	}
	cert, certFile, keyFile, err := selfSigned(dir, func(c *x509.Certificate) {
		c.IsCA, c.BasicConstraintsValid, c.DNSNames = true, true, []string{"*.verify.test"}
		c.KeyUsage |= x509.KeyUsageCertSign
	})
	if err != nil {
		g.broken(axis, "a certificate", err)
		return
	}
	conf := &tls.Config{Certificates: []tls.Certificate{cert}}

	c := exec.Command(bin, certFile, keyFile)
	goCmd := exec.Command("/proc/self/exe")
	goCmd.Env = append(os.Environ(), peerEnv+"="+tlsVerifyGoPeer, "PTOP_SELFTEST_CA="+certFile)
	const (
		any     = "takes any"
		checked = "checked"
		own     = ", its own check"
	)
	for i, prog := range []struct {
		name, lib string
		cmd       *exec.Cmd
		plants    []*tlsVerifyPlant
		notRead   uint64
	}{
		{"OpenSSL", "openssl", c, []*tlsVerifyPlant{
			{how: "take_any", n: 7, row: any, site: "take_any×7", finished: true},
			{how: "ask_after", n: 5, row: any + ", verdict read ×5", site: "ask_after×5 take_any_too×4", finished: true},
			{how: "take_any_too", n: 4, sameAs: "ask_after"},
			{how: "verify", n: 6, row: checked, finished: true},
			{how: "refuse", n: 3, row: checked},
			{how: "by_callback", n: 8, row: checked + own, site: "by_callback×8", finished: true},
			{how: "in_turns", n: 9, row: any, site: "in_turns×9", finished: true},
			{how: "through_memory", n: 10, row: any + ", no peer", site: "through_memory×10", finished: true},
			{how: "by_write", n: 2, finished: true},
		}, 12},
		{"Go", "go", goCmd, []*tlsVerifyPlant{
			{how: "goTakeAny", n: 7, row: any, site: "goTakeAny×7", finished: true},
			{how: "goVerify", n: 6, row: checked, finished: true},
			{how: "goCheckItself", n: 5, row: any + own, site: "goCheckItself×5", finished: true},
			{how: "goCheckBesides", n: 4, row: checked + own, site: "goCheckBesides×4", finished: true},
			{how: "goByHTTP", n: 3, row: any, site: "-×3", finished: true},
		}, 0},
	} {
		func() {
			t, err := startTLSMetaTarget(prog.cmd)
			if err != nil {
				g.broken(axis, "start the "+prog.name+" program", err)
				return
			}
			defer t.stop()
			listener := ""
			if prog.lib == "openssl" {
				l, err := t.next()
				if _, serr := fmt.Sscanf(l, "ready %s", &listener); err != nil || serr != nil {
					g.broken(axis, "the OpenSSL program's listener", fmt.Errorf("%q, %v, %v", l, err, serr))
					return
				}
			}
			byHow := map[string]*tlsVerifyPlant{}
			for j, p := range prog.plants {
				byHow[p.how] = p
				if p.sameAs != "" {
					p.server = byHow[p.sameAs].server
					continue
				}
				// Answered late, so that a socket that does not block has to wait.
				late := func(net.Conn) bool { time.Sleep(20 * time.Millisecond); return true }
				if p.server, err = startTLSMetaServer(fmt.Sprintf("127.0.0.%d", 91+10*i+j), conf, late); err != nil {
					g.broken(axis, "a TLS server", err)
					return
				}
				defer p.server.close()
			}
			sni := func(p *tlsVerifyPlant) string {
				if p.sameAs != "" {
					p = byHow[p.sameAs]
				}
				return strings.ToLower(strings.ReplaceAll(p.how, "_", "-")) + ".verify.test"
			}
			r, _, err := tlsMetaWindow(prog.cmd.Process.Pid, func() error {
				for _, p := range prog.plants {
					if err := t.do(fmt.Sprintf("%s %s %s %d", p.how, p.server.addr, sni(p), p.n)); err != nil {
						return err
					}
				}
				if listener == "" {
					return nil
				}
				// Callers of its own: this process is the client.
				go func() {
					for range 5 {
						if c, err := tls.Dial("tcp4", "127.0.0.1:"+listener, &tls.Config{InsecureSkipVerify: true}); err == nil {
							_ = c.Close()
						}
					}
				}()
				return errors.Join(t.do("serve - - 3"), t.do("serve_memory - - 2"))
			}, collector.SubsystemTLSVerify)
			if err != nil {
				g.broken(axis, prog.name+": the window", err)
				return
			}

			state, detail, attach := tlsVerifyProbe(r)
			g.check(axis, prog.name+": the probe runs whole", state == "active", "active", strings.TrimSpace(state+" "+detail))
			checkAttachPath(g, axis, attach)
			v := r.GetTlsVerification().GetVerification()
			total, unchecked, bare := uint64(0), uint64(0), uint64(0)
			want, wantSites := map[string]string{}, map[string]string{}
			for _, p := range prog.plants {
				total += uint64(p.n)
				if p.row == "" {
					continue
				}
				n := p.n
				for _, q := range prog.plants {
					if q.sameAs == p.how {
						n += q.n
					}
				}
				if saw := len(p.server.states()); p.finished && saw != n {
					g.broken(axis, prog.name+": "+p.how, fmt.Errorf("the server finished %d handshakes, for %d planted", saw, n))
				}
				who := p.server.addr
				row := fmt.Sprintf("%s ×%d %s, %s", sni(p), n, prog.lib, p.row)
				if strings.HasSuffix(p.row, "no peer") {
					row, who = strings.TrimPrefix(row, sni(p)), ""
				}
				want[who], wantSites[who] = row, p.site
				if strings.HasPrefix(p.row, any) {
					unchecked += uint64(n)
					if !strings.Contains(p.row, own) {
						bare += uint64(n)
					}
					if strings.Contains(p.row, "verdict") {
						bare -= uint64(p.n)
					}
				}
			}
			got, gotSites := map[string]string{}, map[string]string{}
			for _, row := range v.GetRows() {
				got[row.GetRemote()] += tlsVerifyRow(row)
				gotSites[row.GetRemote()] += tlsVerifySites(row)
			}
			g.check(axis, prog.name+": what each server's handshakes verify, and how many there were", mapDiff(got, want) == "the same",
				showMap(want), mapDiff(got, want))
			g.check(axis, prog.name+": the function each was begun in, where anything is taken or the program checks", mapDiff(gotSites, wantSites) == "the same",
				showMap(wantSites), mapDiff(gotSites, wantSites))
			g.check(axis, prog.name+": the handshakes add up, and those no call began are said", v.GetHandshakes() == total && v.GetNotRead() == prog.notRead && v.GetPending() == 0 && v.GetUntracked() == 0,
				fmt.Sprintf("%d handshakes, %d not read, 0 pending", total, prog.notRead),
				fmt.Sprintf("%d handshakes, %d not read, %d pending, %d untracked", v.GetHandshakes(), v.GetNotRead(), v.GetPending(), v.GetUntracked()))
			g.check(axis, prog.name+": the report's own total of those unchecked", r.GetTlsVerification().GetUnchecked() == unchecked && r.GetTlsVerification().GetUncheckedNoCustom() == bare,
				fmt.Sprintf("%d, %d with no check known", unchecked, bare), fmt.Sprintf("%d, %d", r.GetTlsVerification().GetUnchecked(), r.GetTlsVerification().GetUncheckedNoCustom()))
		}()
	}
	checkTLSVerifyNone(g, axis, certFile)
}

// checkTLSVerifyNone: the targets nothing can be read of say so, and why.
func checkTLSVerifyNone(g *grader, axis, ca string) {
	sleep := exec.Command("sleep", "60")
	goCmd := exec.Command("/proc/self/exe")
	goCmd.Env = append(os.Environ(), peerEnv+"="+tlsVerifyGoPeer, "PTOP_SELFTEST_CA="+ca)
	in, _ := goCmd.StdinPipe()
	defer in.Close()
	for _, c := range []*exec.Cmd{sleep, goCmd} {
		if err := c.Start(); err != nil {
			g.broken(axis, "start a target", err)
			return
		}
		defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
	}
	// cmd.Start can return before the exec is through: the program is this one's.
	self, _ := os.Readlink("/proc/self/exe")
	for range 200 {
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", sleep.Process.Pid)); err == nil && exe != self {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, c := range []struct {
		claim string
		pid   int
		keep  []string
		noReg bool
		want  string
	}{
		{"a target with no TLS library is unsupported", sleep.Process.Pid, []string{collector.SubsystemTLSMeta, collector.SubsystemTLSVerify}, false, bpf.ErrNoTLSVerify.Error()},
		{"without the tlsmeta probe it is unsupported", goCmd.Process.Pid, []string{collector.SubsystemTLSVerify}, false, "the tlsmeta probe"},
		{"a Go program is unsupported before 5.15", goCmd.Process.Pid, []string{collector.SubsystemTLSMeta, collector.SubsystemTLSVerify}, true, bpf.ErrKernelTooOld.Error()},
	} {
		bpf.NoTaskRegsForSelftest(c.noReg)
		ctx, cancel := context.WithCancel(context.Background())
		feed := collector.StartFeed(ctx, collector.SetConfig{PID: c.pid, Disable: onlySubsystems(c.keep...)})
		bpf.NoTaskRegsForSelftest(false)
		got := "no such probe"
		for _, p := range feed.Set.Probes() {
			if p.Name == collector.SubsystemTLSVerify {
				got = fmt.Sprintf("%s: %s", p.State, p.Detail)
			}
		}
		feed.Stop()
		cancel()
		g.check(axis, c.claim, strings.HasPrefix(got, "unsupported: "+c.want), "unsupported: "+c.want, got)
	}
}
