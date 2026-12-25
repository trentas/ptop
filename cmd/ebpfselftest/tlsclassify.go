//go:build linux && ebpf

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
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

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/tlsclassify.c
var tlsClassifySource []byte

// ─── tlsclassify: what a target's TLS plaintext holds, never the text (#216) ─
//
// An OpenSSL program (testdata/tlsclassify.c) sends plaintext this case wrote,
// to TLS servers in this process, by each path the probe has to follow:
//
//   - A (127.0.0.21): SSL_set_fd and SSL_write. CPFs and emails, with decoys
//     shaped like them (a CPF one check digit off, a millisecond timestamp, a
//     card failing Luhn, a UUID) on lines of their own.
//   - B (127.0.0.22): SSL_write_ex out, SSL_read_ex back, the calls Python's
//     ssl module makes. JWTs out, AWS keys in.
//   - C (127.0.0.23): a socket BIO the program made itself. No SSL_set_fd says
//     which socket: the syscall inside the call does (#297). Cards. Then the
//     same SSL, cleared and given a socket to L (127.0.0.33): its emails must
//     not land on C's row.
//   - D (127.0.0.24): one SSL_write of 10,000 bytes: emails in the first 4,095,
//     CPFs past them, which must not count, and the rest said to be skipped.
//   - A caller from 127.0.0.25 on the program's own listener: counted on the
//     listener's port, and its address nowhere.
//   - E (127.0.0.26): an SSL freed with its socket still open, then a new one
//     at the same address that writes to F (127.0.0.27) through a BIO. The
//     new one's phones must not land on E's row.
//   - G (127.0.0.28) and H (127.0.0.29): connections older than the capture,
//     one written to, one read from. Every call has its destination, the first
//     too. Inside each write to G a callback writes a log file and a UDP
//     socket first, and neither is the destination.
//   - I (127.0.0.30): a memory BIO. The program sends the ciphertext itself
//     once SSL_write returned, so no call has a destination, and I has no row.
//   - J (127.0.0.31): an SSL inside another, as through an HTTPS proxy. The
//     inner calls have no socket of their own; the outer ones are J's, each
//     counted though it ran inside another call.
//   - K (127.0.0.32): a non-blocking SSL_write made again until it is through
//     is one call.
//
// It grades the --for report of a window around the plant: every count, the
// calls and bytes, the rows (no other), nothing lost, and that neither the
// report's JSON nor any reading on the bus holds one planted value.

const (
	tlsCPFsA, tlsEmailsA, tlsDecoysA   = 12, 7, 6
	tlsJWTsB, tlsAWSKeysB              = 9, 5
	tlsCardsC                          = 8
	tlsEmailsD, tlsHiddenCPFsD         = 3, 4
	tlsDBytes                          = 10000
	tlsEmailsE                         = 4
	tlsPhonesF1, tlsPhonesF2           = 3, 5
	tlsEmailsG, tlsCPFsH, tlsCPFsI     = 10, 6, 7
	tlsPhonesJ, tlsEmailsK, tlsEmailsL = 4, 2, 5
	tlsKBytes                          = 16 << 20
)

// tlsPlan is the plaintext the case writes, and every value in it.
type tlsPlan struct {
	a, b, reply, c, d, f1, f2 []byte
	g, h, i, j, k, l          []byte
	caller                    [][]byte
	values                    []string // every planted value, as written
}

func checkTLSClassify(g *grader, _ int) {
	const axis = "tlsclassify"
	dir, err := os.MkdirTemp("", "ptop-selftest-tls-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildCLinked(dir, "tlsclassify", tlsClassifySource, []string{"-O1", "-g"}, []string{"-lssl", "-lcrypto"})
	if err != nil {
		g.broken(axis, "build the OpenSSL program (libssl-dev?)", err)
		return
	}
	cert, certFile, keyFile, err := selfSigned(dir)
	if err != nil {
		g.broken(axis, "a certificate", err)
		return
	}
	plan := newTLSPlan(mrand.New(mrand.NewPCG(uint64(time.Now().UnixNano()), 216)))
	for name, b := range map[string][]byte{"a.txt": plan.a, "b.txt": plan.b, "c.txt": plan.c, "d.bin": plan.d,
		"f1.txt": plan.f1, "f2.txt": plan.f2, "b.len": []byte(strconv.Itoa(len(plan.reply))),
		"g.txt": plan.g, "h.len": []byte(strconv.Itoa(len(plan.h))), "i.txt": plan.i, "j.txt": plan.j, "k.bin": plan.k, "l.txt": plan.l} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			g.broken(axis, "write the plan", err)
			return
		}
	}

	srv := &tls.Config{Certificates: []tls.Certificate{cert}, DynamicRecordSizingDisabled: true}
	var peers []*tlsPeer
	defer func() {
		for _, p := range peers {
			p.close()
		}
	}()
	peer := func(ip string, h func(net.Conn)) string {
		p, err := startTLSPeer(ip, srv, h)
		if err != nil {
			g.broken(axis, "a TLS peer on "+ip, err)
			return ""
		}
		peers = append(peers, p)
		return p.addr
	}
	drain := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	addrs := []string{
		peer("127.0.0.21", drain),
		peer("127.0.0.22", func(c net.Conn) {
			if _, err := io.ReadFull(c, make([]byte, len(plan.b))); err == nil {
				_, _ = c.Write(plan.reply)
			}
			drain(c)
		}),
		peer("127.0.0.23", drain),
		peer("127.0.0.24", drain),
		peer("127.0.0.26", drain),
		peer("127.0.0.27", drain),
		peer("127.0.0.28", drain),
		peer("127.0.0.29", func(c net.Conn) { _, _ = c.Write(plan.h); drain(c) }),
		peer("127.0.0.30", drain),
		peer("127.0.0.31", func(c net.Conn) { drain(tls.Server(c, srv)) }),
		peer("127.0.0.32", func(c net.Conn) {
			if c.(*tls.Conn).Handshake() == nil {
				time.Sleep(300 * time.Millisecond) // the socket buffers fill
			}
			drain(c)
		}),
		peer("127.0.0.33", drain),
	}
	for _, a := range addrs {
		if a == "" {
			return
		}
	}

	cmd := exec.Command(bin, append([]string{dir, certFile, keyFile}, addrs...)...)
	cmd.Stderr = os.Stderr
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		g.broken(axis, "start the program", err)
		return
	}
	defer func() {
		_ = stdin.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	lines := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	next := func(prefix string) (string, error) {
		select {
		case l, ok := <-lines:
			if !ok || !strings.HasPrefix(l, prefix) {
				return "", fmt.Errorf("the program said %q, want %q (its stderr says why)", l, prefix)
			}
			return strings.TrimPrefix(l, prefix), nil
		case <-time.After(15 * time.Second):
			return "", fmt.Errorf("the program did not say %q within 15s", prefix)
		}
	}
	portStr, err := next("ready ")
	if err != nil {
		g.broken(axis, "the program's listener", err)
		return
	}
	port, _ := strconv.Atoi(portStr)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{
		PID:         cmd.Process.Pid,
		TLSClassify: true,
		Disable:     onlySubsystems(collector.SubsystemTLS),
		ListCap:     report.CollectorListCap,
	})
	defer feed.Stop()
	attach := ""
	for _, p := range feed.Set.Probes() {
		if p.Name == collector.SubsystemTLS {
			attach = p.Attach
			if !g.check(axis, "the tls probe runs in classify mode", p.State.Running() && strings.Contains(p.Detail, "--tls-classify"),
				"active, --tls-classify", fmt.Sprintf("%s: %s", p.State, p.Detail)) {
				return
			}
		}
	}

	// Every reading on the bus, as the JSONL export and a subscriber would
	// get it.
	var (
		opened   atomic.Bool
		once     sync.Once
		first    = make(chan struct{})
		mu       sync.Mutex
		onTheBus strings.Builder
	)
	h := feed.Bus.AddHandler(func(v any) {
		c, ok := v.(collector.TLSClassification)
		if !ok {
			return
		}
		b, _ := json.Marshal(c)
		mu.Lock()
		onTheBus.Write(b)
		mu.Unlock()
		if opened.Load() {
			once.Do(func() { close(first) })
		}
	})
	defer feed.Bus.RemoveHandler(h)

	const window = 6 * time.Second
	started := make(chan struct{})
	res := make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, serve.TargetPID(cmd.Process.Pid), feed, nil, serve.CaptureOptions{
			For: window, TopN: report.MaxTopN, ListCap: report.CollectorListCap, Started: started,
		})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		g.broken(axis, "open the window", x.err)
		return
	case <-time.After(10 * time.Second):
		g.broken(axis, "open the window", errors.New("still not open after 10s"))
		return
	}
	opened.Store(true)
	select {
	case <-first:
	case <-time.After(3 * time.Second):
		g.broken(axis, "the window's first reading", errors.New("no classification within 3s of the window opening"))
		return
	}

	// The plant: the program's calls, and the caller on its listener.
	if _, err := stdin.Write([]byte("g")); err != nil {
		g.broken(axis, "start the plant", err)
		return
	}
	callerErr := make(chan error, 1)
	go func() { callerErr <- tlsCaller(port, plan.caller) }()
	if err := <-callerErr; err != nil {
		g.broken(axis, "the caller", err)
		return
	}
	reuse, err := next("reuse ")
	if err != nil {
		g.broken(axis, "the plant", err)
		return
	}
	var outerWrites, outerWBytes, outerReads, outerRBytes, retries uint64
	outerLine, err := next("outer ")
	if err == nil {
		_, err = fmt.Sscan(outerLine, &outerWrites, &outerWBytes, &outerReads, &outerRBytes)
	}
	if err == nil {
		var l string
		if l, err = next("retries "); err == nil {
			retries, err = strconv.ParseUint(l, 10, 64)
		}
	}
	if err != nil {
		g.broken(axis, "the plant", err)
		return
	}
	if _, err := next("done"); err != nil {
		g.broken(axis, "the plant", err)
		return
	}

	var x captureResult
	select {
	case x = <-res:
	case <-time.After(window + 10*time.Second):
		g.broken(axis, "close the window", errors.New("Capture did not return"))
		return
	}
	if x.err != nil {
		g.broken(axis, "close the window", x.err)
		return
	}
	r := x.r.GetTlsClassify()
	if !g.check(axis, "the report has a tls_classify section", r != nil, "present", map[bool]string{true: "present", false: "absent"}[r != nil]) {
		return
	}
	checkAttachPath(g, axis, attach)

	type rowKey struct {
		kind   pb.TlsDestinationKind
		remote string
		port   uint32
		dir    pb.TlsDirection
	}
	rows := map[rowKey]*pb.TlsDestination{}
	for _, d := range r.GetDestinations() {
		rows[rowKey{d.GetKind(), d.GetRemote(), d.GetLocalPort(), d.GetDirection()}] = d
	}
	remote := pb.TlsDestinationKind_TLS_DESTINATION_KIND_REMOTE
	write, read := pb.TlsDirection_TLS_DIRECTION_WRITE, pb.TlsDirection_TLS_DIRECTION_READ
	type want struct {
		name                      string
		key                       rowKey
		calls, inspected, skipped uint64
		counts                    map[pb.DataClass]uint64
	}
	nlines := func(b []byte) uint64 { return uint64(strings.Count(string(b), "\n")) }
	var callerBytes uint64
	for _, l := range plan.caller {
		callerBytes += uint64(len(l))
	}
	wants := []want{
		{"A, SSL_write", rowKey{remote, addrs[0], 0, write}, nlines(plan.a), uint64(len(plan.a)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_CPF: tlsCPFsA, pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsA}},
		{"B, SSL_write_ex", rowKey{remote, addrs[1], 0, write}, nlines(plan.b), uint64(len(plan.b)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_JWT: tlsJWTsB}},
		{"B, SSL_read_ex", rowKey{remote, addrs[1], 0, read}, 1, uint64(len(plan.reply)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_AWS_ACCESS_KEY: tlsAWSKeysB}},
		{"C, a socket BIO of the program's own (#297)", rowKey{remote, addrs[2], 0, write}, nlines(plan.c), uint64(len(plan.c)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_CARD: tlsCardsC}},
		{"L, C's SSL given another socket (#297)", rowKey{remote, addrs[11], 0, write}, nlines(plan.l), uint64(len(plan.l)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsL}},
		{"F, the freed SSL's successor", rowKey{remote, addrs[5], 0, write}, nlines(plan.f2), uint64(len(plan.f2)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_PHONE_BR: tlsPhonesF2}},
		{"G, connected before the capture, written to (#297)", rowKey{remote, addrs[6], 0, write}, nlines(plan.g), uint64(len(plan.g)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsG}},
		{"H, connected before the capture, read from (#297)", rowKey{remote, addrs[7], 0, read}, 1, uint64(len(plan.h)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_CPF: tlsCPFsH}},
		{"no fd: a memory BIO, and an SSL inside another", rowKey{pb.TlsDestinationKind_TLS_DESTINATION_KIND_NO_FD, "", 0, write},
			nlines(plan.i) + nlines(plan.j), uint64(len(plan.i) + len(plan.j)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_CPF: tlsCPFsI, pb.DataClass_DATA_CLASS_PHONE_BR: tlsPhonesJ}},
		{"J, the outer SSL's writes, made inside the inner's calls", rowKey{remote, addrs[9], 0, write}, outerWrites, outerWBytes, 0, nil},
		{"J, the outer SSL's reads", rowKey{remote, addrs[9], 0, read}, outerReads, outerRBytes, 0, nil},
		{fmt.Sprintf("K, one non-blocking SSL_write made again %d times", retries), rowKey{remote, addrs[10], 0, write}, 1, 4095, tlsKBytes - 4095,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsK}},
		{"D, one call past the cap", rowKey{remote, addrs[3], 0, write}, 1, 4095, tlsDBytes - 4095,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsD}},
		{"a caller, by the listener's port", rowKey{pb.TlsDestinationKind_TLS_DESTINATION_KIND_ACCEPTED, "", uint32(port), read},
			uint64(len(plan.caller)), callerBytes, 0, map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_EMAIL: tlsEmailsE}},
		{"E, before its SSL was freed", rowKey{remote, addrs[4], 0, write}, nlines(plan.f1), uint64(len(plan.f1)), 0,
			map[pb.DataClass]uint64{pb.DataClass_DATA_CLASS_PHONE_BR: tlsPhonesF1}},
	}
	for _, w := range wants {
		d := rows[w.key]
		delete(rows, w.key)
		got := "no row"
		if d != nil {
			got = fmt.Sprintf("%d calls, %d inspected, %d skipped, %s", d.GetCalls(), d.GetBytesInspected(), d.GetBytesSkipped(), classCounts(d.GetCounts()))
		}
		wantCounts := make([]*pb.DataClassCount, 0, len(w.counts))
		for c, n := range w.counts {
			wantCounts = append(wantCounts, &pb.DataClassCount{DataClass: c, Count: n})
		}
		ok := d != nil && d.GetCalls() == w.calls && d.GetBytesInspected() == w.inspected &&
			d.GetBytesSkipped() == w.skipped && classCounts(d.GetCounts()) == classCounts(wantCounts)
		g.check(axis, w.name, ok,
			fmt.Sprintf("%d calls, %d inspected, %d skipped, %s", w.calls, w.inspected, w.skipped, classCounts(wantCounts)), got)
	}
	var extra []string
	for k, d := range rows {
		extra = append(extra, fmt.Sprintf("%s %s %d %s: %d calls %s", k.kind, k.remote, k.port, k.dir, d.GetCalls(), classCounts(d.GetCounts())))
	}
	sort.Strings(extra)
	g.check(axis, "no row the program did not plant (I's included: its calls touched no socket)", len(extra) == 0,
		"none", orNone(strings.Join(extra, "; ")))
	if !g.check(axis, "a freed SSL's address was reused, so its successor could inherit its socket", reuse == "yes", "yes", reuse) {
		g.note(axis, "the E and F rows above do not grade SSL_free without a reuse")
	}
	g.check(axis, "the write to K blocked, so it was made again", retries > 0, "1 or more", fmt.Sprint(retries))
	g.check(axis, "nothing lost by the ring", r.LostWriteCalls != nil && r.GetLostWriteCalls() == 0 && r.GetLostReadCalls() == 0,
		"0 and 0", fmt.Sprintf("%v and %v", optU64(r.LostWriteCalls), optU64(r.LostReadCalls)))

	// No planted value anywhere ptop put a reading: the report, and every
	// reading on the bus.
	js, err := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(x.r)
	if err != nil {
		g.broken(axis, "the report's JSON", err)
		return
	}
	mu.Lock()
	bus := onTheBus.String()
	mu.Unlock()
	var leaked []string
	for _, v := range append(plan.values, "127.0.0.25") {
		if strings.Contains(string(js), v) || strings.Contains(bus, v) {
			leaked = append(leaked, v)
		}
	}
	g.check(axis, fmt.Sprintf("none of the %d planted values, nor the caller's address, in the report or on the bus", len(plan.values)),
		len(leaked) == 0, "none", orNone(strings.Join(leaked, ", ")))
}

func classCounts(c []*pb.DataClassCount) string {
	var parts []string
	for _, x := range c {
		parts = append(parts, fmt.Sprintf("%s=%d", strings.ToLower(strings.TrimPrefix(x.GetDataClass().String(), "DATA_CLASS_")), x.GetCount()))
	}
	sort.Strings(parts)
	return "{" + strings.Join(parts, " ") + "}"
}

// ─── The plan ──────────────────────────────────────────────────────────────

func newTLSPlan(r *mrand.Rand) tlsPlan {
	var p tlsPlan
	seen := map[string]bool{}
	value := func(gen func() string) string {
		for {
			v := gen()
			if !seen[v] {
				seen[v] = true
				p.values = append(p.values, v)
				return v
			}
		}
	}
	digits := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('0' + r.IntN(10))
		}
		return string(b)
	}
	cpf := func() string {
		d := []byte(digits(9))
		for i := 9; i < 11; i++ {
			sum := 0
			for j := range i {
				sum += int(d[j]-'0') * (i + 1 - j)
			}
			rest := (sum * 10) % 11
			if rest == 10 {
				rest = 0
			}
			d = append(d, byte('0'+rest))
		}
		s := string(d)
		return s[0:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:]
	}
	email := func(domain string) func() string {
		return func() string { return "user" + digits(6) + "@" + domain }
	}
	card := func() string {
		d := []byte("4" + digits(14) + "0")
		for c := byte('0'); c <= '9'; c++ {
			d[15] = c
			sum := 0
			for i := range 16 {
				v := int(d[15-i] - '0')
				if i%2 == 1 {
					if v *= 2; v > 9 {
						v -= 9
					}
				}
				sum += v
			}
			if sum%10 == 0 {
				break
			}
		}
		s := string(d)
		return s[0:4] + " " + s[4:8] + " " + s[8:12] + " " + s[12:16]
	}
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	jwt := func() string {
		return b64(`{"alg":"HS256","typ":"JWT"}`) + "." + b64(`{"sub":"`+digits(9)+`"}`) + "." + b64(digits(24))
	}
	aws := func() string {
		const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
		b := []byte("AKIA")
		for range 16 {
			b = append(b, chars[r.IntN(len(chars))])
		}
		return string(b)
	}
	phone := func() string { return "+55 11 9" + digits(4) + "-" + digits(4) }

	var a []string
	for range tlsCPFsA {
		a = append(a, fmt.Sprintf(`{"cpf":"%s","n":%d}`, value(cpf), r.IntN(1000)))
	}
	for range tlsEmailsA {
		a = append(a, fmt.Sprintf(`{"to":"%s"}`, value(email("example-a.com"))))
	}
	for range tlsDecoysA {
		// A CPF one check digit off, a millisecond timestamp, a card one
		// Luhn digit off, a UUID: each shaped like a class, none of one.
		c := cpf()
		bad := c[:len(c)-1] + string('0'+(c[len(c)-1]-'0'+1)%10)
		a = append(a, fmt.Sprintf(`{"cpf":"%s","ts":%d,"card":"4111111111111112","id":"3f2a9c1e-7b4d-4e8a-9f3c-2d1e5b6a7c8d"}`,
			bad, 1766483200123+r.IntN(1000)))
	}
	r.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
	p.a = lines(a)

	var b []string
	for range tlsJWTsB {
		b = append(b, "Authorization: Bearer "+value(jwt))
	}
	p.b = lines(b)
	var keys []string
	for range tlsAWSKeysB {
		keys = append(keys, `"`+value(aws)+`"`)
	}
	p.reply = []byte(`{"keys":[` + strings.Join(keys, ",") + `],"ts":1766483200999}` + "\n")

	var c []string
	for range tlsCardsC {
		c = append(c, "card="+value(card))
	}
	p.c = lines(c)

	// D: emails, then spaces to past the cap, then CPFs nothing may count.
	var d []byte
	for range tlsEmailsD {
		d = append(d, fmt.Sprintf("mail %s\n", value(email("example-d.com")))...)
	}
	for len(d) < 4200 {
		d = append(d, ' ')
	}
	for range tlsHiddenCPFsD {
		d = append(d, fmt.Sprintf("cpf %s\n", value(cpf))...)
	}
	for len(d) < tlsDBytes {
		d = append(d, ' ')
	}
	p.d = d

	for range tlsEmailsE {
		p.caller = append(p.caller, []byte(fmt.Sprintf(`{"email":"%s"}`+"\n", value(email("example-e.com")))))
	}
	var f1, f2 []string
	for range tlsPhonesF1 {
		f1 = append(f1, "tel: "+value(phone))
	}
	for range tlsPhonesF2 {
		f2 = append(f2, "tel: "+value(phone))
	}
	p.f1, p.f2 = lines(f1), lines(f2)

	each := func(n int, prefix string, gen func() string) []byte {
		var l []string
		for range n {
			l = append(l, prefix+value(gen))
		}
		return lines(l)
	}
	p.g = each(tlsEmailsG, "to: ", email("example-g.com"))
	p.h = each(tlsCPFsH, "cpf: ", cpf)
	p.i = each(tlsCPFsI, "cpf: ", cpf)
	p.j = each(tlsPhonesJ, "tel: ", phone)
	p.l = each(tlsEmailsL, "to: ", email("example-l.com"))
	p.k = append(each(tlsEmailsK, "to: ", email("example-k.com")), bytes.Repeat([]byte{' '}, tlsKBytes)...)[:tlsKBytes]
	return p
}

func lines(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }

// ─── Peers ─────────────────────────────────────────────────────────────────

type tlsPeer struct {
	addr string
	ln   net.Listener
	mu   sync.Mutex
	open []net.Conn
}

// startTLSPeer serves TLS on ip, a port of its own, handling each connection
// with h.
func startTLSPeer(ip string, cfg *tls.Config, h func(net.Conn)) (*tlsPeer, error) {
	ln, err := tls.Listen("tcp4", ip+":0", cfg)
	if err != nil {
		return nil, err
	}
	p := &tlsPeer{addr: ln.Addr().String(), ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			p.open = append(p.open, c)
			p.mu.Unlock()
			go h(c)
		}
	}()
	return p, nil
}

func (p *tlsPeer) close() {
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.open {
		_ = c.Close()
	}
}

// tlsCaller connects from 127.0.0.25 to the program's listener and sends each
// line in a record of its own, then closes.
func tlsCaller(port int, msgs [][]byte) error {
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.25")}, Timeout: 10 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp4", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	defer c.Close()
	for _, m := range msgs {
		if _, err := c.Write(m); err != nil {
			return err
		}
		// One record per SSL_read: the program reads each before the next
		// is sent.
		time.Sleep(20 * time.Millisecond)
	}
	return c.CloseWrite()
}

// selfSigned makes an ECDSA certificate for 127.0.0.1, as PEM files in dir
// and as a tls.Certificate.
func selfSigned(dir string, edit ...func(*x509.Certificate)) (tls.Certificate, string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(216),
		Subject:      pkix.Name{CommonName: "ptop selftest"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, f := range edit {
		f(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		return tls.Certificate{}, "", "", err
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	return cert, certFile, keyFile, err
}
