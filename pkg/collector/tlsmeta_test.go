package collector

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// tap records what each side of a connection wrote, in order, as the program
// would report it: records up to and with the first change_cipher_spec header,
// and none that carries application data.
type tapped struct {
	send bool // by the client
	b    []byte
}

type tapConn struct {
	net.Conn
	client bool
	log    *[]tapped
	mu     chan struct{}
}

func (c tapConn) Write(b []byte) (int, error) {
	c.mu <- struct{}{}
	*c.log = append(*c.log, tapped{c.client, bytes.Clone(b)})
	<-c.mu
	return c.Conn.Write(b)
}

func testCert(t testing.TB, key any, pub any) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "planted-subject"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"Planted.Example"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs one and returns what each side wrote during it.
func handshake(t testing.TB, client, server *tls.Config) []tapped {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var log []tapped
	mu := make(chan struct{}, 1)
	done := make(chan error, 1)
	srv := tls.Server(tapConn{b, false, &log, mu}, server)
	go func() {
		err := srv.Handshake()
		if err == nil {
			_, err = srv.Write([]byte("x")) // delivers a TLS 1.3 session ticket too
		}
		done <- err
	}()
	cl := tls.Client(tapConn{a, true, &log, mu}, client)
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	if err := cl.Handshake(); err == nil {
		_, _ = cl.Read(make([]byte, 1))
	} else {
		a.Close()
	}
	<-done
	mu <- struct{}{}
	return log
}

// events is the program's: each direction cut at its first application data
// record or after the header of its first change_cipher_spec, and into pieces.
func events(log []tapped, target bool, piece int) []bpf.TLSMetaEvent {
	var out []bpf.TLSMetaEvent
	ended := map[bool]bool{}
	for _, w := range log {
		b := w.b
		n := 0
		for !ended[w.send] && n+5 <= len(b) && b[n] != 23 {
			if b[n] == 20 {
				ended[w.send] = true
				n += 5
				break
			}
			n += 5 + int(b[n+3])<<8 + int(b[n+4])
		}
		if n < len(b) {
			ended[w.send] = true
		}
		for b = b[:n]; len(b) > 0; {
			m := min(piece, len(b))
			out = append(out, bpf.TLSMetaEvent{TsNs: 1, Sock: 7, Family: 2, RPort: 443, LPort: 8443, RAddr: [16]byte{203, 0, 113, 9},
				Send: w.send == target, Data: b[:m]})
			b = b[m:]
		}
	}
	return out
}

func oneRow(t *testing.T, evs []bpf.TLSMetaEvent) TLSHandshakeRow {
	t.Helper()
	a := newTLSMetaAgg()
	for _, e := range evs {
		a.add(e)
	}
	s := a.snapshot()
	if len(s.Rows) != 1 || s.Handshakes != 1 || s.Pending != 0 || s.Rows[0].Count != 1 {
		t.Fatalf("want one handshake in one row: %+v", s)
	}
	for _, c := range a.conns {
		if !c.counted || c.dir[0].raw != nil || c.dir[1].raw != nil || c.dir[0].msg != nil || c.dir[1].msg != nil {
			t.Errorf("bytes of the handshake are still held")
		}
	}
	return s.Rows[0]
}

func TestTLSMetaHandshakes(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ek, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rc, ec := testCert(t, rk, &rk.PublicKey), testCert(t, ek, &ek.PublicKey)
	client := func(f func(*tls.Config)) *tls.Config {
		c := &tls.Config{ServerName: "Api.Example.com", InsecureSkipVerify: true}
		if f != nil {
			f(c)
		}
		return c
	}
	cache := tls.NewLRUClientSessionCache(4)
	shared := &tls.Config{Certificates: []tls.Certificate{rc}, MaxVersion: tls.VersionTLS12}
	resume := client(func(c *tls.Config) { c.ClientSessionCache = cache })
	handshake(t, resume, shared) // fills the cache
	for name, c := range map[string]struct {
		client, server *tls.Config
		want           TLSHandshakeKey
	}{
		"1.3": {client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }), &tls.Config{Certificates: []tls.Certificate{rc}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0304, Group: 0x001d}},
		"1.3 post-quantum": {client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }), &tls.Config{Certificates: []tls.Certificate{rc}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0304, Group: 0x11ec}},
		"1.3 after a retry": {client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP384} }),
			&tls.Config{Certificates: []tls.Certificate{rc}, CurvePreferences: []tls.CurveID{tls.CurveP384}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0304, Group: 0x0018}},
		"1.2 ecdsa": {client(nil), &tls.Config{Certificates: []tls.Certificate{ec}, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{0xc02c}, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0303, Cipher: 0xc02c, Group: 0x0017, Signature: 0x0403, CertKey: "ecdsa", CertBits: 384}},
		"1.2 rsa exchange": {client(func(c *tls.Config) { c.CipherSuites = []uint16{0x009c} }), &tls.Config{Certificates: []tls.Certificate{rc}, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{0x009c}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0303, Cipher: 0x009c, CertKey: "rsa", CertBits: 2048}},
		"1.0": {client(func(c *tls.Config) { c.MinVersion = tls.VersionTLS10; c.CipherSuites = []uint16{0xc013} }),
			&tls.Config{Certificates: []tls.Certificate{rc}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10, CipherSuites: []uint16{0xc013}, CurvePreferences: []tls.CurveID{tls.X25519}},
			TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0301, Cipher: 0xc013, Group: 0x001d, CertKey: "rsa", CertBits: 2048}},
		"1.2 resumed": {resume, shared, TLSHandshakeKey{Outcome: TLSNegotiated, Version: 0x0303, Resumed: true}},
		"no version in common": {client(func(c *tls.Config) { c.MinVersion = tls.VersionTLS13 }), &tls.Config{Certificates: []tls.Certificate{rc}, MaxVersion: tls.VersionTLS12},
			TLSHandshakeKey{Outcome: TLSAlerted, Alert: 70}},
		"1.2 refused certificate": {&tls.Config{ServerName: "Api.Example.com"}, &tls.Config{Certificates: []tls.Certificate{ec}, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{0xc02c}, CurvePreferences: []tls.CurveID{tls.CurveP256}},
			TLSHandshakeKey{Outcome: TLSAlerted, Alert: 42, AlertSent: true, Version: 0x0303, Cipher: 0xc02c, Group: 0x0017, Signature: 0x0403, CertKey: "ecdsa", CertBits: 384}},
	} {
		t.Run(name, func(t *testing.T) {
			log := handshake(t, c.client, c.server)
			for _, piece := range []int{1, 5, 700, 1 << 20} {
				got := oneRow(t, events(log, true, piece)).TLSHandshakeKey
				want := c.want
				want.Role, want.Remote, want.SNI = TLSClient, "203.0.113.9:443", "api.example.com"
				if want.Cipher == 0 { // the server's choice
					want.Cipher = got.Cipher
				}
				if got != want || (want.Outcome == TLSNegotiated && got.Cipher == 0) {
					t.Errorf("pieces of %d:\n got %+v\nwant %+v", piece, got, want)
				}
				// The other end, as the target: its caller's address is nowhere.
				got = oneRow(t, events(log, false, piece)).TLSHandshakeKey
				want.Role, want.Remote, want.LocalPort, want.AlertSent = TLSServer, "", 8443, want.Outcome == TLSAlerted && !want.AlertSent
				if got != want {
					t.Errorf("the server, pieces of %d:\n got %+v\nwant %+v", piece, got, want)
				}
			}
		})
	}
}

func TestTLSMetaOutcomes(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	log := handshake(t, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true}, &tls.Config{Certificates: []tls.Certificate{testCert(t, rk, &rk.PublicKey)}})
	hello := events(log, true, 1<<20)[0]
	for _, c := range []struct {
		name string
		then *bpf.TLSMetaEvent
		wait time.Duration
		want TLSOutcome
	}{
		{"closed", &bpf.TLSMetaEvent{Sock: 7, TsNs: 2, Kind: bpf.TLSMetaEnd}, 0, TLSClosed},
		{"unread", &bpf.TLSMetaEvent{Sock: 7, TsNs: 2, Kind: bpf.TLSMetaLost}, 0, TLSUnread},
		{"close_notify", &bpf.TLSMetaEvent{Sock: 7, TsNs: 2, Data: []byte{21, 3, 3, 0, 2, 1, 0}}, 0, TLSClosed},
		{"unanswered", nil, TLSHandshakeTimeout + time.Second, TLSUnanswered},
	} {
		a := newTLSMetaAgg()
		a.add(hello)
		if s := a.snapshot(); s.Pending != 1 || s.Handshakes != 1 || len(s.Rows) != 0 {
			t.Errorf("%s: begun: %+v", c.name, s)
		}
		if c.then != nil {
			a.add(*c.then)
		}
		a.advance(uint64(c.wait) + 1)
		s := a.snapshot()
		if len(s.Rows) != 1 || s.Rows[0].Outcome != c.want || s.Pending != 0 {
			t.Errorf("%s: %+v", c.name, s)
		}
		a.advance(uint64(c.wait + tlsMetaKeep + time.Minute))
		if len(a.conns) != 0 {
			t.Errorf("%s: a connection counted long ago is still held", c.name)
		}
	}
	// A warning is not the end of it.
	a := newTLSMetaAgg()
	a.add(hello)
	a.add(bpf.TLSMetaEvent{Sock: 7, TsNs: 2, Data: []byte{21, 3, 3, 0, 2, 1, 112}})
	if s := a.snapshot(); s.Pending != 1 {
		t.Errorf("a warning ended the handshake: %+v", s)
	}
}

func TestTLSMetaHTTPAndNotSeen(t *testing.T) {
	a := newTLSMetaAgg()
	at := func(ip string) [16]byte { return net4(ip) }
	for _, ip := range []string{"8.8.8.8", "8.8.8.8", "10.1.2.3", "127.0.0.1", "169.254.169.254", "100.64.3.3", "192.168.0.1"} {
		a.add(bpf.TLSMetaEvent{Kind: bpf.TLSMetaHTTP, Family: 2, RAddr: at(ip), RPort: 80})
	}
	a.add(bpf.TLSMetaEvent{Kind: bpf.TLSMetaLate})
	s := a.snapshot()
	if !reflect.DeepEqual(s.HTTP, []PlaintextHTTPRow{{"8.8.8.8:80", 2}}) || s.HTTPPrivate != 5 || s.NotSeen != 1 {
		t.Errorf("%+v", s)
	}
}

func net4(ip string) (a [16]byte) {
	copy(a[:], net.ParseIP(ip).To4())
	return a
}

// Past the caps a handshake is counted, and in no row.
func TestTLSMetaCaps(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	log := handshake(t, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true}, &tls.Config{Certificates: []tls.Certificate{testCert(t, rk, &rk.PublicKey)}})
	evs := events(log, true, 1<<20)
	a := newTLSMetaAgg()
	const n = tlsMetaRows + 40
	for i := range uint64(n) {
		for _, e := range evs {
			e.Sock, e.RPort = i, uint16(i)
			a.add(e)
		}
	}
	s := a.snapshot()
	if len(s.Rows) != tlsMetaRows || s.Untracked != 40 || s.Handshakes != n || s.Pending != 0 {
		t.Errorf("rows %d, untracked %d, handshakes %d, pending %d", len(s.Rows), s.Untracked, s.Handshakes, s.Pending)
	}
	a = newTLSMetaAgg()
	for i := range uint64(tlsMetaConns + 5) {
		e := evs[0]
		e.Sock = i
		a.add(e)
	}
	if s := a.snapshot(); s.Untracked != 5 || s.Handshakes != tlsMetaConns+5 {
		t.Errorf("past the connections' cap: %+v", s)
	}
}

// What is read comes from the network: no bytes may take ptop down, and every
// handshake begun is accounted for.
func FuzzTLSMeta(f *testing.F) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	log := handshake(f, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true},
		&tls.Config{Certificates: []tls.Certificate{testCert(f, rk, &rk.PublicKey)}, MaxVersion: tls.VersionTLS12})
	evs := events(log, true, 1<<20)
	f.Add(uint64(1), uint8(0))
	f.Fuzz(func(t *testing.T, seed uint64, hits uint8) {
		r := mrand.New(mrand.NewPCG(seed, 1))
		a := newTLSMetaAgg()
		for _, e := range evs {
			b := bytes.Clone(e.Data)
			for range hits % 8 {
				b[r.IntN(len(b))] = byte(r.Uint32())
			}
			for len(b) > 0 {
				m := min(1+r.IntN(900), len(b))
				a.add(bpf.TLSMetaEvent{Sock: 7, TsNs: 1, Send: e.Send, Data: b[:m]})
				b = b[m:]
			}
		}
		a.advance(uint64(time.Minute))
		s, n := a.snapshot(), uint64(0)
		for _, row := range s.Rows {
			n += row.Count
		}
		if n+s.Pending+s.Untracked != s.Handshakes {
			t.Errorf("%d in rows, %d pending, %d untracked of %d", n, s.Pending, s.Untracked, s.Handshakes)
		}
	})
}

func TestTLSMetaRandomDamage(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		log := handshake(t, &tls.Config{ServerName: "a.example", InsecureSkipVerify: true},
			&tls.Config{Certificates: []tls.Certificate{testCert(t, rk, &rk.PublicKey)}, MaxVersion: v})
		evs := events(log, true, 1<<20)
		r := mrand.New(mrand.NewPCG(uint64(v), 2))
		for range 20000 {
			a := newTLSMetaAgg()
			for _, e := range evs {
				b := bytes.Clone(e.Data)
				for range 1 + r.IntN(4) {
					b[r.IntN(len(b))] = byte(r.Uint32())
				}
				a.add(bpf.TLSMetaEvent{Sock: 7, TsNs: 1, Send: e.Send, Data: b[:1+r.IntN(len(b))]})
			}
			a.advance(uint64(time.Minute))
			if s := a.snapshot(); s.Pending != 0 || uint64(len(s.Rows))+s.Untracked != s.Handshakes {
				t.Fatalf("%+v", s)
			}
		}
	}
}

// The value a collector publishes cannot hold a byte of a record.
func TestTLSHandshakesHoldNoBytes(t *testing.T) {
	var walk func(reflect.Type, string)
	walk = func(ty reflect.Type, at string) {
		switch ty.Kind() {
		case reflect.Slice, reflect.Array:
			if ty.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s holds bytes", at)
			}
			walk(ty.Elem(), at+"[]")
		case reflect.Struct:
			if ty == reflect.TypeFor[time.Time]() {
				return
			}
			for i := range ty.NumField() {
				walk(ty.Field(i).Type, at+"."+ty.Field(i).Name)
			}
		case reflect.String:
			if !map[string]bool{".Rows[].TLSHandshakeKey.Remote": true, ".Rows[].TLSHandshakeKey.SNI": true,
				".Rows[].TLSHandshakeKey.CertKey": true, ".HTTP[].Remote": true}[at] {
				t.Errorf("%s is a string nobody declared: what can it carry?", at)
			}
		}
	}
	walk(reflect.TypeFor[TLSHandshakes](), "")
}

func TestHostName(t *testing.T) {
	for in, want := range map[string]string{"A.Example-1_x": "a.example-1_x", "": "", "a b": "", "a\x00b": "", "é": "", strings.Repeat("a", 254): ""} {
		if got := hostName([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Every assigned value of the committed registries has its name.
func TestTLSNamesCoverTheRegistries(t *testing.T) {
	for file, names := range map[string]map[uint16]string{"cipher-suites.csv": tlsCipherNames, "groups.csv": tlsGroupNames,
		"signature-schemes.csv": tlsSignatureNames, "alerts.csv": tlsAlertNames} {
		f, err := os.Open(filepath.Join("..", "..", "internal", "tlsparams", file))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, row := range rows[1:] {
			v, err := strconv.ParseUint(strings.ReplaceAll(row[0], ",0x", ""), 0, 16)
			if err != nil || strings.HasPrefix(row[1], "Reserved") || strings.HasPrefix(row[1], "Unassigned") {
				continue
			}
			n++
			if got := names[uint16(v)]; got == "" || !strings.HasPrefix(row[1], got) {
				t.Errorf("%s %s: %q, want %q", file, row[0], got, row[1])
			}
		}
		if n != len(names) || n == 0 {
			t.Errorf("%s: %d assigned, %d named", file, n, len(names))
		}
	}
	if TLSCipherName(0x1301) != "TLS_AES_128_GCM_SHA256" || TLSGroupName(0xfefe) != "0xfefe" || TLSVersionName(0x0301) != "TLS 1.0" {
		t.Error("names")
	}
}
