//go:build linux && ebpf

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/tlsmeta.c
var tlsMetaSource []byte

// ─── tlsmeta: how a target negotiates TLS (#215) ────────────────────────────
//
// An OpenSSL program (testdata/tlsmeta.c) and a Go one (this binary again)
// make handshakes with servers in this process. What each negotiated is what
// the server's own crypto/tls says of the connection, so nothing here guesses
// what the two libraries prefer. The OpenSSL program:
//
//   - A (127.0.0.51): TLS 1.3. B (.52): TLS 1.2, an RSA certificate. C (.53):
//     TLS 1.2, ECDSA, three handshakes of which two resume the first's session.
//   - D (.54): takes TLS 1.3 alone, and is offered 1.2: its alert. E (.55): the
//     program verifies the certificate and refuses it: the program's alert.
//   - F (.56): closes once it has the ClientHello. G (.57): never answers.
//   - H (.58): STARTTLS. I (.59): a proxy's CONNECT, and TLS through it.
//   - J (.60): the ClientHello by writev, sendmsg and sendto, and the answer by
//     readv, recvmsg and recvfrom, in one piece with what is encrypted.
//   - L (.65): TLS 1.3 with no change_cipher_spec of the client's: its first
//     encrypted record is told by its type alone.
//   - K (.61): connected before the capture, written to in it.
//   - HTTP in the clear to an address that is not private (198.51.100.7, on lo
//     for the case) and to one that is.
//   - callers from 127.0.0.66 on its own listener.
//
// The Go program: TLS 1.3 with its own preferences, and TLS 1.0.
//
// It grades the --for report of a window around each plant: every row, no other
// row, the totals. A second tracer beside it keeps what the kernel copied: every
// record of it is a handshake's, and the secret each connection carried is
// nowhere, there or in the report. This process is the other end of every
// handshake, and none of its own counts.

const (
	tlsMetaGoPeer = "tlsmetago:"
	tlsMetaSecret = "PLANTED-SECRET-215"
	tlsMetaPublic = "198.51.100.7"
)

// tlsMetaServer is one server, and what its library says of each connection.
type tlsMetaServer struct {
	addr string
	ln   net.Listener
	mu   sync.Mutex
	saw  []tls.ConnectionState
	open []net.Conn
}

func (s *tlsMetaServer) states() []tls.ConnectionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]tls.ConnectionState(nil), s.saw...)
}

func (s *tlsMetaServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.open {
		_ = c.Close()
	}
}

// before runs on each connection ahead of TLS; one that returns false is the
// whole of it.
func startTLSMetaServer(ip string, cfg *tls.Config, before func(net.Conn) bool) (*tlsMetaServer, error) {
	ln, err := net.Listen("tcp4", ip+":0")
	if err != nil {
		return nil, err
	}
	s := &tlsMetaServer{addr: ln.Addr().String(), ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.open = append(s.open, c)
			s.mu.Unlock()
			go func() {
				if before != nil && !before(c) {
					return
				}
				t := tls.Server(c, cfg)
				if t.Handshake() == nil {
					s.mu.Lock()
					s.saw = append(s.saw, t.ConnectionState())
					s.mu.Unlock()
				}
				_, _ = io.Copy(io.Discard, t)
				_ = t.Close()
			}()
		}
	}()
	return s, nil
}

// readLine reads one line a byte at a time, so that nothing past it is taken.
func readLine(c net.Conn) string {
	var b []byte
	for one := make([]byte, 1); ; {
		if n, err := c.Read(one); n != 1 || err != nil {
			return ""
		}
		if b = append(b, one[0]); one[0] == '\n' {
			return string(b)
		}
	}
}

func readRecord(c net.Conn) []byte {
	h := make([]byte, 5)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil
	}
	b := make([]byte, binary.BigEndian.Uint16(h[3:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil
	}
	return append(h, b...)
}

// tlsMetaTarget is a program told what to do a line at a time.
type tlsMetaTarget struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan string
}

func startTLSMetaTarget(cmd *exec.Cmd) (*tlsMetaTarget, error) {
	t := &tlsMetaTarget{cmd: cmd, lines: make(chan string, 4)}
	cmd.Stderr = os.Stderr
	t.in, _ = cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		for sc := bufio.NewScanner(out); sc.Scan(); {
			t.lines <- sc.Text()
		}
		close(t.lines)
	}()
	return t, nil
}

func (t *tlsMetaTarget) next() (string, error) {
	select {
	case l, ok := <-t.lines:
		if !ok {
			return "", errors.New("the program ended (its stderr says why)")
		}
		return l, nil
	case <-time.After(15 * time.Second):
		return "", errors.New("the program said nothing for 15s")
	}
}

func (t *tlsMetaTarget) do(line string) error {
	if _, err := io.WriteString(t.in, line+"\n"); err != nil {
		return err
	}
	if l, err := t.next(); err != nil || l != "ok" {
		return fmt.Errorf("%q: %q, %v", line, l, err)
	}
	return nil
}

func (t *tlsMetaTarget) stop() {
	_ = t.in.Close()
	done := make(chan struct{})
	go func() { _ = t.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = t.cmd.Process.Kill()
		<-done
	}
}

// runTLSMetaGo is the Go program: "<addr> <sni> <min> <max> <n>" a line.
func runTLSMetaGo() {
	for sc := bufio.NewScanner(os.Stdin); sc.Scan(); {
		var addr, sni string
		var lo, hi uint16
		var n int
		if _, err := fmt.Sscan(sc.Text(), &addr, &sni, &lo, &hi, &n); err != nil {
			os.Exit(1)
		}
		for range n {
			c, err := tls.Dial("tcp4", addr, &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: lo, MaxVersion: hi,
				CipherSuites: tlsMetaSuites(hi)})
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			_, _ = io.WriteString(c, tlsMetaSecret)
			_ = c.Close()
		}
		fmt.Println("ok")
	}
	os.Exit(0)
}

// tlsMetaSuites is what TLS 1.0 needs by name, and the defaults for the rest.
func tlsMetaSuites(hi uint16) []uint16 {
	if hi == tls.VersionTLS10 {
		return []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
	}
	return nil
}

// tlsMetaWindow attaches to the program, opens a --for window, plants, and
// returns the report and what a second tracer saw the kernel copy. The probes
// named beside it run too, and have to have read their baseline before the plant.
func tlsMetaWindow(pid int, plant func() error, beside ...string) (*pb.CaptureReport, []bpf.TLSMetaEvent, error) {
	second, err := bpf.OpenTLSMetaTracer(bpf.TargetPID(pid))
	if err != nil {
		return nil, nil, fmt.Errorf("the second tracer: %w", err)
	}
	var copied []bpf.TLSMetaEvent
	read := make(chan struct{})
	go func() {
		defer close(read)
		for rec := new(ringbuf.Record); ; {
			err := second.ReadRaw(rec)
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil {
				continue
			}
			if e, err := bpf.ParseTLSMetaEvent(rec.RawSample); err == nil {
				e.Data = bytes.Clone(e.Data)
				copied = append(copied, e)
			}
		}
	}()
	defer second.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{PID: pid, Disable: onlySubsystems(append(beside, collector.SubsystemTLSMeta)...), ListCap: report.CollectorListCap})
	defer feed.Stop()
	var opened atomic.Bool
	meta, verify := make(chan struct{}, 1), make(chan struct{}, 1)
	h := feed.Bus.AddHandler(func(v any) {
		c := meta
		switch v.(type) {
		case collector.TLSHandshakes:
		case collector.TLSVerification:
			c = verify
		default:
			return
		}
		if opened.Load() {
			select {
			case c <- struct{}{}:
			default:
			}
		}
	})
	defer feed.Bus.RemoveHandler(h)
	started, res := make(chan struct{}), make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, serve.TargetPID(pid), feed, nil, serve.CaptureOptions{
			For: 6 * time.Second, TopN: report.MaxTopN, ListCap: report.CollectorListCap, Started: started})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		return nil, nil, fmt.Errorf("open the window: %w", x.err)
	}
	opened.Store(true)
	baselines := []chan struct{}{meta}
	if feed.Set.TLSVerifyEBPF != nil {
		baselines = append(baselines, verify)
	}
	for _, c := range baselines {
		select {
		case <-c:
		case <-time.After(3 * time.Second):
			return nil, nil, errors.New("no reading within 3s of the window opening")
		}
	}
	if err := plant(); err != nil {
		return nil, nil, err
	}
	x := <-res
	second.Interrupt()
	<-read
	return x.r, copied, x.err
}

// tlsMetaRow is a row as the case compares them.
func tlsMetaRow(r *pb.TlsHandshakeRow) string {
	p := func(x *pb.TlsParam) string {
		if x == nil {
			return "-"
		}
		return x.GetName()
	}
	where := r.GetRemote()
	if r.GetRole() == pb.TlsRole_TLS_ROLE_SERVER {
		where = fmt.Sprintf("listener %d", r.GetLocalPort())
	}
	out := fmt.Sprintf("%s %s %s %s %s %s", where, r.GetSni(), strings.ToLower(strings.TrimPrefix(r.GetOutcome().String(), "TLS_OUTCOME_")),
		p(r.GetVersion()), p(r.GetCipher()), p(r.GetGroup()))
	if r.GetCertKey() != "" {
		out += fmt.Sprintf(" %s-%d by %s", r.GetCertKey(), r.GetCertBits(), p(r.GetSignature()))
	}
	if r.GetResumed() {
		out += " resumed"
	}
	if a := r.GetAlert(); a != nil {
		out += fmt.Sprintf(" %s sent=%t", a.GetName(), r.GetAlertSent())
	}
	return out
}

// tlsMetaTruth is the row one server's connection must be in, by what that
// server says of it.
func tlsMetaTruth(where string, s tls.ConnectionState, cert string) string {
	group := "-"
	if s.CurveID != 0 {
		group = collector.TLSGroupName(uint16(s.CurveID))
	}
	out := fmt.Sprintf("%s %s negotiated %s %s %s", where, strings.ToLower(s.ServerName), collector.TLSVersionName(s.Version), collector.TLSCipherName(s.CipherSuite), group)
	if s.Version <= tls.VersionTLS12 && !s.DidResume {
		out += " " + cert
	}
	if s.DidResume {
		if s.Version <= tls.VersionTLS12 {
			// The session's group is the server's to remember: this handshake
			// exchanged no key.
			out = strings.Replace(out, " "+group, " -", 1)
		}
		out += " resumed"
	}
	return out
}

// tlsMetaCopied says what the kernel copied that is not a handshake's record.
func tlsMetaCopied(evs []bpf.TLSMetaEvent) (records int, bad string) {
	type stream struct {
		sock uint64
		send bool
	}
	by := map[stream][]byte{}
	for _, e := range evs {
		by[stream{e.Sock, e.Send}] = append(by[stream{e.Sock, e.Send}], e.Data...)
	}
	for k, b := range by {
		if bytes.Contains(b, []byte(tlsMetaSecret)) {
			bad = "the secret"
		}
		for len(b) >= 5 {
			if b[0] < 20 || b[0] > 22 {
				return records, fmt.Sprintf("a record of type %d on socket %d", b[0], k.sock)
			}
			records++
			n := 5 + int(binary.BigEndian.Uint16(b[3:]))
			if b[0] == 20 && len(b) > 5 {
				return records, fmt.Sprintf("%d bytes past the change_cipher_spec of socket %d", len(b)-5, k.sock)
			}
			if b[0] == 20 || n > len(b) {
				break
			}
			b = b[n:]
		}
	}
	return records, bad
}

func checkTLSMetaRows(g *grader, axis, label string, r *pb.CaptureReport, want map[string]uint64, other map[string]string) {
	h := r.GetTlsHandshakes()
	if !g.check(axis, label+": the report has a tls_handshakes section", h != nil, "present", strconv.FormatBool(h != nil)) {
		return
	}
	got := map[string]uint64{}
	var sum uint64
	for _, row := range h.GetHandshakes().GetRows() {
		got[tlsMetaRow(row)] += row.GetCount()
	}
	var keys []string
	for k, n := range want {
		keys = append(keys, k)
		sum += n
	}
	sort.Strings(keys)
	for _, k := range keys {
		g.check(axis, label+": "+k, got[k] == want[k], strconv.FormatUint(want[k], 10), strconv.FormatUint(got[k], 10))
		delete(got, k)
	}
	var extra []string
	for k, n := range got {
		extra = append(extra, fmt.Sprintf("%d of %s", n, k))
	}
	sort.Strings(extra)
	g.check(axis, label+": no other handshake", len(extra) == 0, "none", fmt.Sprintf("%d: %s", len(extra), strings.Join(extra, "; ")))
	t := h.GetHandshakes()
	totals := map[string]string{
		"handshakes": strconv.FormatUint(t.GetHandshakes()-t.GetPending(), 10), "pending": strconv.FormatUint(t.GetPending(), 10),
		"untracked": strconv.FormatUint(t.GetUntracked(), 10), "not seen": strconv.FormatUint(t.GetNotSeen(), 10),
		"private http": strconv.FormatUint(t.GetPlaintextHttpPrivate(), 10), "http": "none", "lost": fmt.Sprint(t.GetRingLost()),
	}
	for i, p := range t.GetPlaintextHttp() {
		if i == 0 {
			totals["http"] = ""
		}
		totals["http"] += fmt.Sprintf("%s %d", p.GetRemote(), p.GetConnections())
	}
	wantTotals := map[string]string{"handshakes": strconv.FormatUint(sum, 10), "pending": "0", "untracked": "0", "not seen": "0",
		"private http": "0", "http": "none", "lost": "0"}
	for k, v := range other {
		wantTotals[k] = v
	}
	g.check(axis, label+": the totals", fmt.Sprint(totals) == fmt.Sprint(wantTotals), fmt.Sprint(wantTotals), fmt.Sprint(totals))
}

func checkTLSMeta(g *grader, _ int) {
	const axis = "tlsmeta"
	dir, err := os.MkdirTemp("", "ptop-selftest-tlsmeta-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildCLinked(dir, "tlsmeta", tlsMetaSource, []string{"-O1", "-g"}, []string{"-lssl", "-lcrypto"})
	if err != nil {
		g.broken(axis, "build the OpenSSL program (libssl-dev?)", err)
		return
	}
	ec, certFile, keyFile, err := selfSigned(dir)
	if err != nil {
		g.broken(axis, "a certificate", err)
		return
	}
	rsaCert, err := tlsMetaRSA()
	if err != nil {
		g.broken(axis, "an RSA certificate", err)
		return
	}
	// The public address is a documentation one, on lo for as long as the case.
	if out, err := exec.Command("ip", "addr", "add", tlsMetaPublic+"/32", "dev", "lo").CombinedOutput(); err != nil {
		g.broken(axis, "an address on lo", fmt.Errorf("%v: %s", err, out))
		return
	}
	defer func() { _ = exec.Command("ip", "addr", "del", tlsMetaPublic+"/32", "dev", "lo").Run() }()

	conf := func(c tls.Certificate, lo, hi uint16) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: lo, MaxVersion: hi, CipherSuites: tlsMetaSuites(hi)}
	}
	// One server hello, recorded from this library, for the raw calls: with a
	// change_cipher_spec and application data in the same piece.
	hello, flight, cannedTruth, err := cannedHandshake(conf(ec, tls.VersionTLS13, tls.VersionTLS13))
	if err != nil {
		g.broken(axis, "a handshake to replay", err)
		return
	}
	helloFile := filepath.Join(dir, "hello.bin")
	if err := os.WriteFile(helloFile, hello, 0o600); err != nil {
		g.broken(axis, "a handshake to replay", err)
		return
	}
	httpPeer := func(c net.Conn) bool {
		defer c.Close()
		for {
			for l := "a request"; strings.TrimSpace(l) != ""; { // up to its empty line
				if l = readLine(c); l == "" {
					return false
				}
			}
			if _, err := io.WriteString(c, "HTTP/1.1 204 No Content\n"); err != nil {
				return false
			}
		}
	}
	srv := map[string]*tlsMetaServer{}
	for _, s := range []struct {
		name, ip string
		cfg      *tls.Config
		before   func(net.Conn) bool
	}{
		{"A", "127.0.0.51", conf(ec, tls.VersionTLS12, tls.VersionTLS13), nil},
		{"B", "127.0.0.52", conf(rsaCert, tls.VersionTLS12, tls.VersionTLS12), nil},
		{"C", "127.0.0.53", conf(ec, tls.VersionTLS12, tls.VersionTLS12), nil},
		{"D", "127.0.0.54", conf(ec, tls.VersionTLS13, tls.VersionTLS13), nil},
		{"E", "127.0.0.55", conf(ec, tls.VersionTLS12, tls.VersionTLS12), nil},
		{"F", "127.0.0.56", nil, func(c net.Conn) bool { readRecord(c); c.Close(); return false }},
		{"G", "127.0.0.57", nil, func(c net.Conn) bool { _, _ = io.Copy(io.Discard, c); return false }},
		{"H", "127.0.0.58", conf(ec, tls.VersionTLS13, tls.VersionTLS13), func(c net.Conn) bool {
			_, _ = io.WriteString(c, "220 hello\r\n")
			readLine(c)
			_, _ = io.WriteString(c, "220 go ahead\r\n")
			return true
		}},
		{"I", "127.0.0.59", conf(ec, tls.VersionTLS13, tls.VersionTLS13), func(c net.Conn) bool {
			readLine(c)
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\n")
			return true
		}},
		{"J", "127.0.0.60", nil, func(c net.Conn) bool { readRecord(c); _, _ = c.Write(flight); return false }},
		{"K", "127.0.0.61", conf(ec, tls.VersionTLS13, tls.VersionTLS13), nil},
		{"http", tlsMetaPublic, nil, httpPeer},
		{"http private", "127.0.0.62", nil, httpPeer},
		{"L", "127.0.0.65", conf(ec, tls.VersionTLS13, tls.VersionTLS13), nil},
		{"M", "127.0.0.63", conf(ec, tls.VersionTLS12, tls.VersionTLS13), nil},
		{"N", "127.0.0.64", conf(rsaCert, tls.VersionTLS10, tls.VersionTLS10), nil},
	} {
		if srv[s.name], err = startTLSMetaServer(s.ip, s.cfg, s.before); err != nil {
			g.broken(axis, "a server on "+s.ip, err)
			return
		}
		defer srv[s.name].close()
	}
	at := func(name string) string { return srv[name].addr }

	c, err := startTLSMetaTarget(exec.Command(bin, certFile, keyFile))
	if err != nil {
		g.broken(axis, "start the OpenSSL program", err)
		return
	}
	defer c.stop()
	ready, err := c.next()
	port, perr := strconv.Atoi(strings.TrimPrefix(ready, "ready "))
	if err == nil && perr == nil {
		err = c.do("old " + at("K"))
	}
	if err := errors.Join(err, perr); err != nil {
		g.broken(axis, "the OpenSSL program", err)
		return
	}
	goCmd := exec.Command("/proc/self/exe")
	goCmd.Env = append(os.Environ(), peerEnv+"="+tlsMetaGoPeer)
	gt, err := startTLSMetaTarget(goCmd)
	if err != nil {
		g.broken(axis, "start the Go program", err)
		return
	}
	defer gt.stop()

	const callers = 3
	var served []tls.ConnectionState
	plantC := func() error {
		for _, l := range []string{
			"tls " + at("A") + " a.example 3 5 -",
			"tls " + at("B") + " B.Example 2 4 -",
			"tls " + at("C") + " c.example 2 3 r",
			"tls " + at("D") + " d.example 2 2 f",
			"tls " + at("E") + " - 2 2 vf",
			"tls " + at("F") + " f.example 3 2 f",
			"hang " + at("G") + " g.example",
			"greet " + at("H") + " h.example STARTTLS",
			"greet " + at("I") + " through.example CONNECT",
			"raw " + at("J") + " 2 " + helloFile,
			"tls " + at("L") + " bare.example 3 3 d",
			"oldsend",
			"http " + at("http") + " 4",
			"http " + at("http private") + " 3",
		} {
			if err := c.do(l); err != nil {
				return err
			}
		}
		done := make(chan error, 1)
		go func() {
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.66")}, Timeout: 5 * time.Second}
			for range callers {
				t, err := tls.DialWithDialer(d, "tcp4", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: "served.example"})
				if err != nil {
					done <- err
					return
				}
				served = append(served, t.ConnectionState())
				_, _ = io.WriteString(t, tlsMetaSecret)
				_ = t.Close()
			}
			done <- nil
		}()
		return errors.Join(c.do(fmt.Sprintf("accept %d", callers)), <-done)
	}
	plantGo := func() error {
		return errors.Join(gt.do(fmt.Sprintf("%s go.example %d %d 6", at("M"), tls.VersionTLS12, tls.VersionTLS13)),
			gt.do(fmt.Sprintf("%s old-go.example %d %d 2", at("N"), tls.VersionTLS10, tls.VersionTLS10)))
	}
	type result struct {
		r      *pb.CaptureReport
		copied []bpf.TLSMetaEvent
		err    error
	}
	goRes := make(chan result, 1)
	go func() {
		r, cp, err := tlsMetaWindow(gt.cmd.Process.Pid, plantGo)
		goRes <- result{r, cp, err}
	}()
	cr, copied, cerr := tlsMetaWindow(c.cmd.Process.Pid, plantC)
	gr := <-goRes
	if err := errors.Join(cerr, gr.err); err != nil {
		g.broken(axis, "the window", err)
		return
	}

	want := map[string]uint64{}
	add := func(where string, states []tls.ConnectionState, n int, cert string) {
		if len(states) != n {
			g.broken(axis, "the plant", fmt.Errorf("%s: its server finished %d handshakes, want %d", where, len(states), n))
		}
		for _, s := range states {
			want[tlsMetaTruth(where, s, cert)]++
		}
	}
	const ecdsaCert, rsaByPSS = "ecdsa-256 by ecdsa_secp256r1_sha256", "rsa-2048 by rsa_pss_rsae_sha256"
	add(at("A"), srv["A"].states(), 5, "")
	add(at("B"), srv["B"].states(), 4, rsaByPSS)
	add(at("C"), srv["C"].states(), 3, ecdsaCert)
	add(at("H"), srv["H"].states(), 1, "")
	add(at("I"), srv["I"].states(), 1, "")
	add(at("L"), srv["L"].states(), 3, "")
	want[tlsMetaTruth(at("J"), cannedTruth, "")] = 6
	want[at("D")+" d.example alert - - - protocol_version sent=false"] = 2
	want[at("F")+" f.example closed - - -"] = 2
	for _, s := range served {
		// The client's side of the same handshake: it asked for the name.
		s.ServerName = "served.example"
		want[tlsMetaTruth(fmt.Sprintf("listener %d", port), s, ecdsaCert)]++
	}
	// Refused by the program: its server never finished one to ask. The suite
	// is C's, which has the same configuration. The library reads a record at a
	// time and refused the certificate before it read the key exchange, so there
	// is no group and no signature to know.
	if st := srv["C"].states(); len(st) > 0 {
		want[fmt.Sprintf("%s  alert TLS 1.2 %s - ecdsa-256 by - unknown_ca sent=true", at("E"), collector.TLSCipherName(st[0].CipherSuite))] = 2
	}
	checkTLSMetaRows(g, axis, "OpenSSL", cr, want, map[string]string{
		"pending": "1", "not seen": "1", "http": fmt.Sprintf("%s 4", at("http")), "private http": "3"})

	want = map[string]uint64{}
	add(at("M"), srv["M"].states(), 6, "")
	add(at("N"), srv["N"].states(), 2, "rsa-2048 by -")
	checkTLSMetaRows(g, axis, "Go", gr.r, want, nil)

	records, bad := tlsMetaCopied(append(copied, gr.copied...))
	g.check(axis, "every record the kernel copied is a handshake's, and none of them holds what the connections carried",
		bad == "" && records > 60, "over 60 records, nothing else", fmt.Sprintf("%d, %q", records, bad))
	cj, _ := protojson.Marshal(cr)
	gj, _ := protojson.Marshal(gr.r)
	all := string(cj) + string(gj)
	leaked := ""
	for _, s := range []string{tlsMetaSecret, "127.0.0.66", "ptop selftest", "planted-subject", "/g HTTP", "Authorization"} {
		if strings.Contains(all, s) {
			leaked += s + " "
		}
	}
	g.check(axis, "no secret, certificate subject or caller's address in the reports", leaked == "", "none", leaked)
	checkTLSMetaLoss(g, axis, c, at("A"))
}

// checkTLSMetaLoss reads one tracer whose ring is a page and nobody reads, beside
// one that is read: what the first held and what it says it lost are what the
// second read.
func checkTLSMetaLoss(g *grader, axis string, c *tlsMetaTarget, addr string) {
	pid := bpf.TargetPID(c.cmd.Process.Pid)
	restore := bpf.ShrinkTLSMetaRingForSelftest()
	small, err := bpf.OpenTLSMetaTracer(pid)
	restore()
	if err != nil {
		g.broken(axis, "a tracer with a small ring", err)
		return
	}
	defer small.Close()
	whole, err := bpf.OpenTLSMetaTracer(pid)
	if err != nil {
		g.broken(axis, "a tracer beside it", err)
		return
	}
	defer whole.Close()
	if err := c.do("tls " + addr + " loss.example 3 40 -"); err != nil {
		g.broken(axis, "the plant", err)
		return
	}
	drain := func(t *bpf.TLSMetaTracer) (n uint64) {
		for rec := new(ringbuf.Record); ; n++ {
			if err := t.ReadRaw(rec); err != nil {
				if n == 0 && errors.Is(err, bpf.ErrTLSMetaIdle) {
					if err = t.ReadRaw(rec); err == nil {
						continue
					}
				}
				return n
			}
		}
	}
	all, held := drain(whole), drain(small)
	n, err := small.Counts()
	g.check(axis, "a ring that filled: what it held and what it says it lost are all there was",
		err == nil && n.RingLost > 0 && held+n.RingLost == all && all >= 80, fmt.Sprintf("%d records, some of them lost", all), fmt.Sprintf("%d held, %d lost, %v", held, n.RingLost, err))
}

func tlsMetaRSA() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(215), Subject: pkix.Name{CommonName: "planted-subject"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

type firstWrites struct {
	net.Conn
	b *bytes.Buffer
}

func (c firstWrites) Write(b []byte) (int, error) { c.b.Write(b); return c.Conn.Write(b) }

// cannedHandshake is a TLS 1.3 ClientHello of this library, and the flight that
// answered it, with what the server says of the two.
func cannedHandshake(cfg *tls.Config) (hello, flight []byte, s tls.ConnectionState, err error) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var out, back bytes.Buffer
	srv := tls.Server(firstWrites{b, &back}, cfg)
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	cl := tls.Client(firstWrites{a, &out}, &tls.Config{ServerName: "raw.example", InsecureSkipVerify: true, SessionTicketsDisabled: true})
	if err = cl.Handshake(); err != nil {
		return
	}
	go func() { _, _ = io.Copy(io.Discard, cl) }()
	if err = <-done; err != nil {
		return
	}
	hello = out.Bytes()
	hello = hello[:5+int(binary.BigEndian.Uint16(hello[3:]))]
	flight = bytes.Clone(back.Bytes())
	return hello, flight, srv.ConnectionState(), nil
}
