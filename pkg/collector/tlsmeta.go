package collector

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

//go:generate go run ../../internal/tlsparams/gen.go

// How a target negotiates TLS (#215), from the records of its handshakes.
// Build-tag-free: the parser and the count are tested on any OS.

const (
	// TLSHandshakeTimeout is how long a handshake waits for its next record
	// before it counts as unanswered.
	TLSHandshakeTimeout = 10 * time.Second

	tlsMetaRows  = 512
	tlsMetaConns = 8192
	// tlsMetaKeep is how long a connection is remembered once it is counted: the
	// rest of its handshake is still coming.
	tlsMetaKeep = 30 * time.Second
	// tlsMetaMax bounds what is held of one direction: the program's own bound,
	// and a chunk past it.
	tlsMetaMax = 32 << 10
)

// The records and messages of a handshake.
const (
	tlsRecCCS       = 20
	tlsRecAlert     = 21
	tlsRecHandshake = 22

	tlsMsgClientHello       = 1
	tlsMsgServerHello       = 2
	tlsMsgCertificate       = 11
	tlsMsgServerKeyExchange = 12
	tlsMsgServerHelloDone   = 14
)

const tls13 = 0x0304

// helloRetry is the random that makes a ServerHello a HelloRetryRequest (RFC
// 8446, 4.1.3): it carries the group the server wants, and is the last thing
// in the clear that has to be read.
var helloRetry = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

type tlsStream struct {
	raw []byte // records not yet read whole
	msg []byte // handshake messages not yet read whole
	bad bool
}

type tlsConn struct {
	key     TLSHandshakeKey
	dir     [2]tlsStream // the target's reads and its sends
	last    uint64       // of its last record
	remote  netip.AddrPort
	lport   uint16
	hello   bool // a ClientHello was read
	done    bool // the server's flight ended (TLS 1.2): it was not resumed
	counted bool

	verify    bpf.TLSVerifyInfo // what the library was told of it; ID 0: not known
	verifyDue bool              // a client's, and that is still to come
	helloAt   uint64
}

type tlsMetaAgg struct {
	verify *tlsVerifyAgg // nil without the tlsverify probe
	conns  map[uint64]*tlsConn
	rows   map[TLSHandshakeKey]uint64
	http   map[netip.AddrPort]uint64
	out    TLSHandshakes // the totals; no list in it
	swept  uint64
}

func newTLSMetaAgg() *tlsMetaAgg {
	return &tlsMetaAgg{conns: map[uint64]*tlsConn{}, rows: map[TLSHandshakeKey]uint64{}, http: map[netip.AddrPort]uint64{}}
}

func tlsMetaRemote(e bpf.TLSMetaEvent) netip.AddrPort {
	a := netip.AddrFrom16(e.RAddr).Unmap()
	if e.Family == 2 {
		a = netip.AddrFrom4([4]byte(e.RAddr[:4]))
	}
	return netip.AddrPortFrom(a, e.RPort)
}

// privateAddr says whether an address is one no public network routes: the
// private and link-local ranges, loopback, and a carrier's shared space.
func privateAddr(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (a *tlsMetaAgg) add(e bpf.TLSMetaEvent) {
	switch e.Kind {
	case bpf.TLSMetaLate:
		a.out.NotSeen++
		return
	case bpf.TLSMetaHTTP:
		r := tlsMetaRemote(e)
		if privateAddr(r.Addr()) {
			a.out.HTTPPrivate++
		} else if _, ok := a.http[r]; ok || len(a.http) < tlsMetaRows {
			a.http[r]++
		} else {
			a.out.HTTPUntracked++
		}
		return
	}
	if e.Kind == bpf.TLSMetaVerify || e.Kind == bpf.TLSMetaResult {
		switch c := a.conns[e.Sock]; {
		case a.verify == nil:
		case e.Kind == bpf.TLSMetaResult:
			a.verify.result(e.Verify.ID)
		case e.Sock == 0 && e.TsNs >= a.verify.from:
			a.verify.count(e.Verify, "", "")
		case c != nil:
			c.verify = e.Verify
			a.verify.join(c)
		}
		return
	}
	c := a.conns[e.Sock]
	if c == nil {
		// A handshake begins with a ClientHello. A socket met later in one has
		// nothing to say that can be believed.
		if e.Kind != bpf.TLSMetaBytes {
			return
		}
		if len(a.conns) >= tlsMetaConns {
			if len(e.Data) >= 5 && e.Data[0] == tlsRecHandshake {
				a.out.Handshakes++
				a.out.Untracked++
			}
			return
		}
		c = &tlsConn{remote: tlsMetaRemote(e), lport: e.LPort}
		a.conns[e.Sock] = c
	}
	c.last = e.TsNs
	if c.counted {
		return
	}
	switch e.Kind {
	case bpf.TLSMetaBytes:
		dir := 0
		if e.Send {
			dir = 1
		}
		a.read(c, dir, e.Data)
	case bpf.TLSMetaEnd:
		a.settle(c, TLSClosed)
	case bpf.TLSMetaLost:
		a.settle(c, TLSUnread)
	}
}

// read takes the next bytes of one direction, and reads the records and the
// messages they complete.
func (a *tlsMetaAgg) read(c *tlsConn, dir int, b []byte) {
	s := &c.dir[dir]
	if s.bad {
		return
	}
	s.raw = append(s.raw, b...)
	for !c.counted && len(s.raw) >= 5 {
		typ, n := s.raw[0], int(binary.BigEndian.Uint16(s.raw[3:]))
		if typ == tlsRecCCS {
			// Its body may never come: the program ends the direction here.
			a.ccs(c, dir)
			return
		}
		if len(s.raw) < 5+n {
			break
		}
		body := s.raw[5 : 5+n]
		switch typ {
		case tlsRecAlert:
			if len(body) == 2 {
				a.alert(c, dir, body[0], body[1])
			}
		case tlsRecHandshake:
			s.msg = append(s.msg, body...)
			for !c.counted && len(s.msg) >= 4 {
				m := int(s.msg[1])<<16 | int(s.msg[2])<<8 | int(s.msg[3])
				if len(s.msg) < 4+m {
					break
				}
				// The message may settle the handshake, which lets go of all of this.
				if a.message(c, dir, s.msg[0], s.msg[4:4+m]); !c.counted {
					s.msg = s.msg[4+m:]
				}
			}
		}
		if c.counted {
			return
		}
		s.raw = s.raw[5+n:]
	}
	if len(s.raw)+len(s.msg) > tlsMetaMax {
		a.settle(c, TLSUnread)
	}
}

func (a *tlsMetaAgg) ccs(c *tlsConn, dir int) {
	if !c.hello {
		c.counted = true // met past its ClientHello
		a.out.NotSeen++
		a.wipe(c)
		return
	}
	if c.key.Version == 0 {
		// A client's, after a HelloRetryRequest nobody read, or before any answer
		// (early data): the server's has still to come.
		c.dir[dir].bad = true
		return
	}
	server := (c.key.Role == TLSServer) == (dir == 1)
	c.key.Resumed = c.key.Resumed || (server && !c.done)
	a.settle(c, TLSNegotiated)
}

func (a *tlsMetaAgg) alert(c *tlsConn, dir int, level, desc uint8) {
	switch {
	case !c.hello:
	case desc == 0: // close_notify
		a.settle(c, TLSClosed)
	case level == 2:
		c.key.Alert, c.key.AlertSent = desc, dir == 1
		a.settle(c, TLSAlerted)
	}
}

func (a *tlsMetaAgg) message(c *tlsConn, dir int, typ uint8, b []byte) {
	if typ == tlsMsgClientHello {
		if c.hello {
			return // again, after a HelloRetryRequest
		}
		sni, ech, ok := parseClientHello(b)
		if !ok {
			return
		}
		c.hello = true
		a.out.Handshakes++
		a.out.Pending++
		c.key.SNI, c.key.ECH = sni, ech
		if dir == 1 {
			c.key.Role, c.key.Remote = TLSClient, c.remote.String()
			a.verify.hello(c)
		} else {
			c.key.Role, c.key.LocalPort = TLSServer, c.lport
		}
		return
	}
	server := (c.key.Role == TLSServer) == (dir == 1)
	if !c.hello || !server {
		return
	}
	switch typ {
	case tlsMsgServerHello:
		h, ok := parseServerHello(b)
		if !ok {
			return
		}
		c.key.Version, c.key.Cipher, c.key.Group, c.key.Resumed = h.version, h.cipher, h.group, h.resumed
		if h.version >= tls13 {
			a.settle(c, TLSNegotiated) // the rest of it is encrypted
		}
	case tlsMsgCertificate:
		c.key.CertKey, c.key.CertBits = certKey(b)
	case tlsMsgServerKeyExchange:
		c.key.Group, c.key.DHBits, c.key.Signature = parseServerKeyExchange(b, c.key.Version, tlsCipherNames[c.key.Cipher])
	case tlsMsgServerHelloDone:
		c.done = true
	}
}

// settle counts a handshake, once, and forgets its bytes.
func (a *tlsMetaAgg) settle(c *tlsConn, o TLSOutcome) {
	if c.counted {
		return
	}
	c.counted = true
	defer a.wipe(c)
	if !c.hello {
		return
	}
	a.out.Pending--
	c.key.Outcome = o
	if _, ok := a.rows[c.key]; !ok && len(a.rows) >= tlsMetaRows {
		a.out.Untracked++
		return
	}
	a.rows[c.key]++
}

// wipe lets go of what was held of the records: a certificate names its subject.
func (a *tlsMetaAgg) wipe(c *tlsConn) {
	c.dir = [2]tlsStream{}
}

// advance gives up on what has waited too long, by the records' clock.
func (a *tlsMetaAgg) advance(now uint64) {
	if now < a.swept+uint64(200*time.Millisecond) {
		return
	}
	a.swept = now
	for k, c := range a.conns {
		a.verify.overdue(c, now)
		switch {
		case !c.counted && now > c.last+uint64(TLSHandshakeTimeout):
			a.settle(c, TLSUnanswered)
			c.last = now
		case c.counted && now > c.last+uint64(tlsMetaKeep):
			delete(a.conns, k)
		}
	}
}

func (a *tlsMetaAgg) snapshot() TLSHandshakes {
	out := a.out
	for k, n := range a.rows {
		out.Rows = append(out.Rows, TLSHandshakeRow{k, n})
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		x, y := out.Rows[i], out.Rows[j]
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return fmt.Sprint(x.TLSHandshakeKey) < fmt.Sprint(y.TLSHandshakeKey)
	})
	for r, n := range a.http {
		out.HTTP = append(out.HTTP, PlaintextHTTPRow{r.String(), n})
	}
	sort.Slice(out.HTTP, func(i, j int) bool {
		x, y := out.HTTP[i], out.HTTP[j]
		return x.Connections > y.Connections || (x.Connections == y.Connections && x.Remote < y.Remote)
	})
	return out
}

// tlsReader takes fields off the front of a message. After a field that is not
// there, every one reads as empty and ok is false.
type tlsReader struct {
	b  []byte
	ok bool
}

func (r *tlsReader) take(n int) []byte {
	if !r.ok || len(r.b) < n {
		r.ok, r.b = false, nil
		return make([]byte, min(n, 32))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *tlsReader) u8() int     { return int(r.take(1)[0]) }
func (r *tlsReader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *tlsReader) vec8() []byte {
	return r.sized(r.u8())
}
func (r *tlsReader) vec16() []byte { return r.sized(int(r.u16())) }
func (r *tlsReader) sized(n int) []byte {
	v := r.take(n)
	if !r.ok {
		return nil
	}
	return v
}

func (r *tlsReader) extensions(each func(typ uint16, b []byte)) {
	if len(r.b) == 0 {
		return // before TLS 1.2 a hello may have none
	}
	x := tlsReader{r.vec16(), r.ok}
	for x.ok && len(x.b) > 0 {
		typ, body := x.u16(), x.vec16()
		if x.ok {
			each(typ, body)
		}
	}
	r.ok = r.ok && x.ok
}

const (
	tlsExtServerName        = 0
	tlsExtPreSharedKey      = 41
	tlsExtSupportedVersions = 43
	tlsExtKeyShare          = 51
	tlsExtECH               = 0xfe0d
)

func parseClientHello(b []byte) (sni string, ech, ok bool) {
	r := tlsReader{b, true}
	r.take(2 + 32) // the legacy version and the random
	r.vec8()       // the session
	r.vec16()      // the ciphers offered
	r.vec8()       // the compressions
	r.extensions(func(typ uint16, x []byte) {
		switch typ {
		case tlsExtServerName:
			n := tlsReader{x, true}
			n = tlsReader{n.vec16(), n.ok}
			for n.ok && len(n.b) > 0 {
				kind, name := n.u8(), n.vec16()
				if n.ok && kind == 0 {
					sni = sniName(name)
				}
			}
		case tlsExtECH:
			ech = true
		}
	})
	return sni, ech, r.ok
}

// sniName is a server name as asked for, in lower case; empty when it is none.
func sniName(b []byte) string {
	if len(b) == 0 || len(b) > 253 {
		return ""
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	return strings.ToLower(string(b))
}

type serverHello struct {
	version, cipher, group uint16
	resumed                bool
}

func parseServerHello(b []byte) (h serverHello, ok bool) {
	r := tlsReader{b, true}
	h.version = r.u16()
	retry := [32]byte(r.take(32)) == helloRetry
	r.vec8()
	h.cipher = r.u16()
	r.u8()
	r.extensions(func(typ uint16, x []byte) {
		v := tlsReader{x, true}
		switch typ {
		case tlsExtSupportedVersions:
			if n := v.u16(); v.ok {
				h.version = n
			}
		case tlsExtKeyShare:
			if n := v.u16(); v.ok {
				h.group = n
			}
		case tlsExtPreSharedKey:
			h.resumed = !retry
		}
	})
	return h, r.ok
}

// parseServerKeyExchange reads the exchange of TLS 1.2 or before: what it is
// depends on the cipher suite, by name.
func parseServerKeyExchange(b []byte, version uint16, cipher string) (group, dhBits, sig uint16) {
	r := tlsReader{b, true}
	switch {
	case strings.Contains(cipher, "_PSK_"):
		return 0, 0, 0
	case strings.HasPrefix(cipher, "TLS_ECDH"):
		if r.u8() != 3 { // named_curve
			return 0, 0, 0
		}
		group = r.u16()
		r.vec8()
	case strings.HasPrefix(cipher, "TLS_DH"):
		p := r.vec16()
		for len(p) > 0 && p[0] == 0 {
			p = p[1:]
		}
		if len(p) > 0 && len(p) < 1<<12 {
			dhBits = uint16((len(p)-1)*8 + bits.Len8(p[0]))
		}
		r.vec16()
		r.vec16()
	default:
		return 0, 0, 0
	}
	if !r.ok {
		return 0, 0, 0
	}
	if version == 0x0303 && !strings.Contains(cipher, "_anon_") {
		if s := r.u16(); r.ok {
			sig = s
		}
	}
	return group, dhBits, sig
}

// certKey is the kind and size of the leaf certificate's key, and nothing else
// of it.
func certKey(b []byte) (string, uint16) {
	r := tlsReader{b, true}
	r.take(3)
	n := r.take(3)
	leaf := r.sized(int(n[0])<<16 | int(n[1])<<8 | int(n[2]))
	if !r.ok {
		return "", 0
	}
	c, err := x509.ParseCertificate(leaf)
	if err != nil {
		return "", 0
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "rsa", uint16(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ecdsa", uint16(k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "ed25519", 256
	}
	return "", 0
}

// TLSVersionName is a version as people write it.
func TLSVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case tls13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func tlsName(names map[uint16]string, v uint16) string {
	if n := names[v]; n != "" {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}

// TLSCipherName, TLSGroupName, TLSSignatureName and TLSAlertName are IANA's
// names, and the number in hex for one the registry does not have.
func TLSCipherName(v uint16) string    { return tlsName(tlsCipherNames, v) }
func TLSGroupName(v uint16) string     { return tlsName(tlsGroupNames, v) }
func TLSSignatureName(v uint16) string { return tlsName(tlsSignatureNames, v) }
func TLSAlertName(v uint8) string      { return tlsName(tlsAlertNames, uint16(v)) }
