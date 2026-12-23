package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

// record builds a ring record as tls.bpf.c lays it out.
func record(h bpf.TLSEventHeader, data string) []byte {
	raw := make([]byte, bpf.TLSEventHeaderSize+4096)
	le := binary.LittleEndian
	le.PutUint64(raw[0:], h.TsNs)
	le.PutUint32(raw[8:], h.TGID)
	le.PutUint32(raw[12:], h.PID)
	le.PutUint32(raw[16:], uint32(h.FD))
	le.PutUint32(raw[20:], h.Dir)
	le.PutUint32(raw[24:], uint32(h.Len))
	le.PutUint32(raw[28:], uint32(len(data)))
	le.PutUint16(raw[32:], h.Family)
	le.PutUint16(raw[34:], h.LPort)
	le.PutUint16(raw[36:], h.RPort)
	raw[38] = h.Sock
	copy(raw[40:56], h.LAddr[:])
	copy(raw[56:72], h.RAddr[:])
	copy(raw[bpf.TLSEventHeaderSize:], data)
	return raw
}

func v4(s string) (a [16]byte) {
	copy(a[:4], net.ParseIP(s).To4())
	return a
}

func v6(s string) (a [16]byte) {
	copy(a[:], net.ParseIP(s).To16())
	return a
}

func inet4(local string, lport uint16, remote string, rport uint16) bpf.TLSEventHeader {
	return bpf.TLSEventHeader{Sock: bpf.TLSSockInet, Family: 2, LAddr: v4(local), LPort: lport, RAddr: v4(remote), RPort: rport, FD: 5}
}

func destByKey(t *testing.T, snap TLSClassification) map[string]TLSDestination {
	t.Helper()
	out := map[string]TLSDestination{}
	for _, d := range snap.Destinations {
		k := fmt.Sprintf("%s|%s|%d|%s", d.Kind, d.Remote, d.LocalPort, d.Dir)
		if _, dup := out[k]; dup {
			t.Fatalf("two rows for %s", k)
		}
		out[k] = d
	}
	return out
}

func countOf(d TLSDestination, c DataClass) uint64 {
	for _, x := range d.Counts {
		if x.Class == c {
			return x.Count
		}
	}
	return 0
}

func TestTLSClassAggDestinations(t *testing.T) {
	listener := netEndpoint{family: 2, port: 8443} // 0.0.0.0:8443
	a := newTLSClassAgg(func(local netEndpoint, _ uint64) bool { return listensOn([]netEndpoint{listener}, local) })

	w := inet4("10.0.0.2", 51000, "203.0.113.7", 443)
	a.consume(record(w, `{"cpf":"529.982.247-25"}`))
	a.consume(record(w, `{"email":"a@example.com"}`))
	r := w
	r.Dir = bpf.TLSDirRead
	a.consume(record(r, `ok`))

	// Two callers on the target's listener share its row, by port.
	for _, peer := range []string{"198.51.100.1", "198.51.100.2"} {
		h := inet4("10.0.0.2", 8443, peer, 40000)
		h.Dir = bpf.TLSDirRead
		a.consume(record(h, `Authorization: Bearer AKIAIOSFODNN7EXAMPLE`))
	}

	v6h := bpf.TLSEventHeader{Sock: bpf.TLSSockInet, Family: 10, LAddr: v6("2001:db8::2"), LPort: 50000, RAddr: v6("2001:db8::1"), RPort: 443}
	a.consume(record(v6h, `x`))
	a.consume(record(bpf.TLSEventHeader{Sock: bpf.TLSSockNoFD, FD: -1}, `4111 1111 1111 1111`))
	a.consume(record(bpf.TLSEventHeader{Sock: bpf.TLSSockOther, FD: 3}, `nothing`))

	// A call past the per-call cap: its rest is skipped, and said so.
	big := w
	big.Len = 10000
	a.consume(record(big, strings.Repeat("a", 4095)))

	got := destByKey(t, a.snapshot())
	want := map[string]struct {
		calls, inspected, skipped uint64
		class                     DataClass
		n                         uint64
	}{
		"remote|203.0.113.7:443|0|write":   {3, 24 + 25 + 4095, 10000 - 4095, DataClassCPF, 1},
		"remote|203.0.113.7:443|0|read":    {1, 2, 0, DataClassUnspecified, 0},
		"accepted||8443|read":              {2, 2 * 42, 0, DataClassAWSAccessKey, 2},
		"remote|[2001:db8::1]:443|0|write": {1, 1, 0, DataClassUnspecified, 0},
		"no_fd||0|write":                   {1, 19, 0, DataClassCard, 1},
		"not_inet||0|write":                {1, 7, 0, DataClassUnspecified, 0},
	}
	if len(got) != len(want) {
		t.Errorf("%d rows, want %d: %v", len(got), len(want), got)
	}
	for k, w := range want {
		d, ok := got[k]
		if !ok {
			t.Errorf("no row %s", k)
			continue
		}
		if d.Calls != w.calls || d.BytesInspected != w.inspected || d.BytesSkipped != w.skipped {
			t.Errorf("%s: calls %d inspected %d skipped %d, want %d %d %d", k, d.Calls, d.BytesInspected, d.BytesSkipped, w.calls, w.inspected, w.skipped)
		}
		if w.class != DataClassUnspecified && countOf(d, w.class) != w.n {
			t.Errorf("%s: %s %d, want %d", k, w.class, countOf(d, w.class), w.n)
		}
	}
	if d := got["remote|203.0.113.7:443|0|write"]; countOf(d, DataClassEmail) != 1 {
		t.Errorf("email: %d, want 1", countOf(d, DataClassEmail))
	}
	for _, d := range got {
		if d.Kind == TLSDestAccepted && strings.Contains(d.Remote, "198.51.100") {
			t.Errorf("an accepted row names its caller: %q", d.Remote)
		}
	}
}

// Past the cap, every new destination folds into one row per direction.
func TestTLSClassAggOverflow(t *testing.T) {
	a := newTLSClassAgg(nil)
	a.maxRows = 4
	for i := range 10 {
		a.consume(record(inet4("10.0.0.2", 50000, fmt.Sprintf("203.0.113.%d", i), 443), `a@example.com`))
	}
	got := destByKey(t, a.snapshot())
	if len(got) != 5 {
		t.Fatalf("%d rows, want 4 and the overflow: %v", len(got), got)
	}
	o := got["overflow||0|write"]
	if o.Calls != 6 || countOf(o, DataClassEmail) != 6 {
		t.Fatalf("overflow row %+v, want the 6 calls past the cap", o)
	}
}

// consume zeroes the whole record, header and all, whatever it held; a
// record that does not parse too.
func TestTLSClassAggZeroesTheRecord(t *testing.T) {
	a := newTLSClassAgg(nil)
	for _, raw := range [][]byte{
		record(inet4("10.0.0.2", 1, "10.0.0.3", 2), "jane@example.com 529.982.247-25"),
		[]byte("short and secret: jane@example.com"),
	} {
		a.consume(raw)
		for i, b := range raw {
			if b != 0 {
				t.Fatalf("byte %d of the record is %#x after consume", i, b)
			}
		}
	}
	if a.garbled != 1 {
		t.Fatalf("garbled %d, want 1", a.garbled)
	}
}

// The verdict's cache and the rescan's rules (#195's listensOn, read again
// only when the table predates the call).
func TestTLSListeners(t *testing.T) {
	var now uint64 = 1000
	reads := 0
	table := []netEndpoint{{family: 2, port: 443}}
	l := &tlsListeners{
		read:   func() []netEndpoint { reads++; return append([]netEndpoint(nil), table...) },
		now:    func() uint64 { return now },
		minGap: 100,
	}
	l.refresh() // at 1000
	ep := func(port uint16) netEndpoint { return netEndpoint{family: 2, addr: v4("10.0.0.2"), port: port} }

	if !l.accepted(ep(443), 900) || reads != 1 {
		t.Fatalf("a listener's connection: accepted %v, reads %d", l.accepted(ep(443), 900), reads)
	}
	// A connection on no listener, made before the table: no rescan.
	if l.accepted(ep(50000), 999) || reads != 1 {
		t.Fatalf("an older call rescanned: reads %d", reads)
	}
	// A new listener, and a call after the table, inside the gap: no rescan,
	// and the refusal is not cached.
	table = append(table, netEndpoint{family: 2, port: 8443})
	now = 1050
	if l.accepted(ep(8443), 1040) || reads != 1 {
		t.Fatalf("rescanned inside the gap: reads %d", reads)
	}
	// Past the gap: rescanned, and found.
	now = 1200
	if !l.accepted(ep(8443), 1150) || reads != 2 {
		t.Fatalf("not rescanned past the gap: reads %d", reads)
	}
	// Cached now: no read for the next.
	now = 5000
	if !l.accepted(ep(8443), 4000) || reads != 2 {
		t.Fatalf("a found verdict was not cached: reads %d", reads)
	}
}

// The only string a reading carries is an address the collector formatted:
// whatever plaintext a record holds, no part of it reaches the output, and
// every record is zeroed once counted.
func FuzzTLSClassAggEmitsNoText(f *testing.F) {
	f.Add([]byte("jane@example.com 529.982.247-25 AKIAIOSFODNN7EXAMPLE"), uint8(1), uint16(2), uint32(0), int32(100))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----"), uint8(0), uint16(10), uint32(1), int32(5000))
	f.Add([]byte{0xff, 0x00, '@', ':', '/', '/'}, uint8(2), uint16(0), uint32(7), int32(-1))
	remote := regexp.MustCompile(`^(\d{1,3}(\.\d{1,3}){3}|\[[0-9a-f:.]+\]):\d{1,5}$`)
	f.Fuzz(func(t *testing.T, data []byte, sock uint8, family uint16, dir uint32, n int32) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		a := newTLSClassAgg(func(local netEndpoint, _ uint64) bool { return local.port%2 == 0 })
		h := bpf.TLSEventHeader{Sock: sock % 3, Family: family, Dir: dir, Len: n,
			LAddr: v4("10.0.0.2"), LPort: uint16(len(data)), RAddr: v4("192.0.2.9"), RPort: 443}
		raw := record(h, string(data))
		a.consume(raw)
		for i, b := range raw {
			if b != 0 {
				t.Fatalf("byte %d left after consume", i)
			}
		}
		for _, d := range a.snapshot().Destinations {
			if d.Remote != "" && !remote.MatchString(d.Remote) {
				t.Fatalf("remote %q is not an address", d.Remote)
			}
			if d.Remote != "" && d.Kind != TLSDestRemote {
				t.Fatalf("a %s row names a remote", d.Kind)
			}
			if d.Dir != "write" && d.Dir != "read" {
				t.Fatalf("direction %q", d.Dir)
			}
			for _, c := range d.Counts {
				if c.Class == DataClassUnspecified || c.Class >= numDataClasses {
					t.Fatalf("class %d", c.Class)
				}
			}
		}
	})
}
