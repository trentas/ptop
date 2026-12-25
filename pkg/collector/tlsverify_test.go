package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// verifyRig is a tlsmeta aggregate with the library's side counted, and one
// client's handshake to replay on any socket.
type verifyRig struct {
	*tlsMetaAgg
	evs []bpf.TLSMetaEvent
	now uint64
}

func newVerifyRig(t *testing.T, stackOf func(uint64) int32) *verifyRig {
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	log := handshake(t, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true}, &tls.Config{Certificates: []tls.Certificate{testCert(t, ek, &ek.PublicKey)}})
	r := &verifyRig{tlsMetaAgg: newTLSMetaAgg(), evs: events(log, true, 1<<20), now: 1 << 40}
	r.verify = newTLSVerifyAgg(stackOf)
	return r
}

// hello sends the ClientHello of socket s, and rest what follows it.
func (r *verifyRig) hello(s uint64) { r.play(s, r.evs[:1]) }
func (r *verifyRig) rest(s uint64)  { r.play(s, r.evs[1:]) }
func (r *verifyRig) play(s uint64, evs []bpf.TLSMetaEvent) {
	for _, e := range evs {
		r.now += 1000
		e.Sock, e.TsNs = s, r.now
		r.add(e)
	}
}

func (r *verifyRig) told(s uint64, i bpf.TLSVerifyInfo) {
	r.now += 1000
	r.add(bpf.TLSMetaEvent{Kind: bpf.TLSMetaVerify, Sock: s, TsNs: r.now, Verify: i})
}

func (r *verifyRig) later(d time.Duration) {
	r.now += uint64(d)
	r.advance(r.now)
}

func (r *verifyRig) snap() TLSVerification {
	return r.verify.snapshot(func(s int32) TLSVerifySite {
		return TLSVerifySite{Site: symbol.Frame{Func: map[int32]string{1: "a", 2: "a", 3: "b"}[s]}, SiteKnown: true}
	})
}

func sumVerify(v TLSVerification) (n uint64) {
	for _, r := range v.Rows {
		if r.Remote != "" {
			n += r.Count
		}
	}
	return n + v.NotRead + v.Pending + v.Untracked
}

func TestTLSVerifyJoinsTheLibraryAndTheSocket(t *testing.T) {
	r := newVerifyRig(t, func(c uint64) int32 { return int32(c) })
	r.hello(1)
	if s := r.snap(); s.Pending != 1 || s.Handshakes != 1 || len(s.Rows) != 0 {
		t.Fatalf("only its hello: %+v", s)
	}
	r.told(1, bpf.TLSVerifyInfo{ID: 11, Lib: bpf.TLSLibOpenSSL, Copy: 1})
	r.rest(1)
	r.hello(2) // the server answers ahead of the library's record
	r.rest(2)
	r.told(2, bpf.TLSVerifyInfo{ID: 12, Lib: bpf.TLSLibOpenSSL, Copy: 2})
	r.hello(3)
	r.told(3, bpf.TLSVerifyInfo{ID: 13, Lib: bpf.TLSLibOpenSSL, Copy: 3})
	r.hello(4)
	r.told(4, bpf.TLSVerifyInfo{ID: 14, Lib: bpf.TLSLibGo, Checks: true})
	r.told(0, bpf.TLSVerifyInfo{ID: 15, Lib: bpf.TLSLibOpenSSL}) // through memory
	r.add(bpf.TLSMetaEvent{Kind: bpf.TLSMetaResult, Verify: bpf.TLSVerifyInfo{ID: 12}})
	r.add(bpf.TLSMetaEvent{Kind: bpf.TLSMetaResult, Verify: bpf.TLSVerifyInfo{ID: 99}})
	r.hello(5) // no library watched made it
	r.later(tlsVerifyWait / 2)
	if s := r.snap(); s.NotRead != 0 || s.Pending != 1 {
		t.Errorf("given up on too soon: %+v", s)
	}
	r.later(300 * time.Millisecond)

	s := r.snap()
	if s.Handshakes != 5 || s.NotRead != 1 || s.Pending != 0 || sumVerify(s) != s.Handshakes || len(s.Rows) != 3 {
		t.Fatalf("%+v", s)
	}
	open := TLSVerifyKey{Library: TLSLibraryOpenSSL, Remote: "203.0.113.9:443", SNI: "api.example.com"}
	if x := s.Rows[0]; x.TLSVerifyKey != open || x.Count != 3 || x.ResultRead != 1 || x.Copies != 3 ||
		len(x.Sites) != 2 || x.Sites[0].Count != 2 || x.Sites[0].Site.Func != "a" || x.Sites[1].Count != 1 {
		t.Errorf("the one not checked: %+v", x)
	}
	if x := s.Rows[1]; x.TLSVerifyKey != (TLSVerifyKey{Library: TLSLibraryOpenSSL}) || x.Count != 1 {
		t.Errorf("through memory: %+v", x)
	}
	if x := s.Rows[2]; !x.Checked || x.Library != TLSLibraryGo || x.Count != 1 || x.Sites != nil {
		t.Errorf("the one checked comes last: %+v", x)
	}
}

func TestTLSVerifyAServerIsNotCounted(t *testing.T) {
	r := newVerifyRig(t, nil)
	for _, e := range r.evs {
		e.Send = !e.Send
		e.Sock = 1
		r.add(e)
	}
	if s := r.snap(); s.Handshakes != 0 || s.Pending != 0 {
		t.Errorf("%+v", s)
	}
}

// What the ring still holds of before the library was watched is nobody's gap.
func TestTLSVerifyCountsFromItsAttach(t *testing.T) {
	r := newVerifyRig(t, nil)
	r.verify.from = r.now + 1500 // between the first hello and the second
	r.hello(1)
	r.hello(2)
	r.told(2, bpf.TLSVerifyInfo{ID: 1, Lib: bpf.TLSLibGo})
	r.later(time.Second)
	if s := r.snap(); s.Handshakes != 1 || s.NotRead != 0 || len(s.Rows) != 1 || s.Rows[0].Count != 1 {
		t.Errorf("%+v", s)
	}
}

func TestTLSVerifyCaps(t *testing.T) {
	r := newVerifyRig(t, func(c uint64) int32 { return int32(c) })
	v := r.verify
	for i := range uint64(tlsVerifyIDs + 10) {
		v.count(bpf.TLSVerifyInfo{ID: i + 1, Copy: i + 1}, "a", "")
	}
	if len(v.ids) != tlsVerifyIDs || len(v.order) != tlsVerifyIDs {
		t.Errorf("%d and %d handshakes remembered", len(v.ids), len(v.order))
	}
	s := v.snapshot(func(s int32) TLSVerifySite {
		return TLSVerifySite{Site: symbol.Frame{Offset: uint64(s)}, SiteKnown: true}
	})
	if x := s.Rows[0]; x.Count != tlsVerifyIDs+10 || x.Copies != tlsVerifyStks || len(x.Sites) != tlsVerifySites || x.OmittedSites != tlsVerifyStks-tlsVerifySites {
		t.Errorf("%d, %d copies, %d sites and %d left out", x.Count, x.Copies, len(x.Sites), x.OmittedSites)
	}
	for i := range 2 * tlsVerifyRows {
		r.verify.out.Handshakes++
		c := &tlsConn{verify: bpf.TLSVerifyInfo{ID: 1}, verifyDue: true}
		c.key.Remote = time.Duration(i).String()
		r.verify.out.Pending++
		v.join(c)
	}
	if s := v.snapshot(func(int32) TLSVerifySite { return TLSVerifySite{} }); len(s.Rows) != tlsVerifyRows || s.Untracked != tlsVerifyRows+1 || s.Pending != 0 {
		t.Errorf("%d rows, %d untracked, %d pending", len(s.Rows), s.Untracked, s.Pending)
	}
}

func TestPickTLSSite(t *testing.T) {
	f := func(mod, fn string) symbol.Frame { return symbol.Frame{Module: mod, Func: fn} }
	for want, frames := range map[string][]symbol.Frame{
		"fetch":           {f("/usr/lib/libssl.so.3", "SSL_do_handshake"), f("libssl.so.3", "SSL_connect"), f("/app", "fetch"), f("/app", "main")},
		"":                {f("/app", "crypto/tls.(*Conn).clientHandshake"), f("/app", "net/http.(*persistConn).addTLS.func2"), f("/app", "runtime.goexit")},
		"main.dial":       {f("/app", "crypto/tls.(*Conn).HandshakeContext"), f("/app", "crypto/tls.Dial"), f("/app", "main.dial")},
		"network.Connect": {f("/app", "crypto/tls.Dial"), f("/app", "network.Connect")},
		"Curl_ssl":        {f("libssl.so.3", ""), f("libcurl.so.4", "Curl_ssl")},
	} {
		got, ok := pickTLSSite(frames)
		if got.Func != want || ok != (want != "") {
			t.Errorf("%q, %v; want %q", got.Func, ok, want)
		}
	}
}
