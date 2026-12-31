package collector

import (
	"net"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

func v4row(saddr string, sport uint16, daddr string, dport uint16, state uint32) bpf.NetSnapshot {
	return bpf.NetSnapshot{
		Family: 2, State: state,
		SAddr: net.ParseIP(saddr).To4(), SPort: sport,
		DAddr: net.ParseIP(daddr).To4(), DPort: dport,
	}
}

// A listener is not a connection (#195). Its row's remote is 0.0.0.0:0, and a
// consumer counted it as a peer. A closed connection is not one either, any
// more.
func TestNetConnFromRowDropsListenersAndClosed(t *testing.T) {
	for _, st := range []uint32{tcpStateLISTEN, tcpStateCLOSE} {
		if nc, ok := netConnFromRow(v4row("0.0.0.0", 8080, "0.0.0.0", 0, st), false, false, nil, 0, 0); ok {
			t.Errorf("state %s published as %+v, want no row", mapTCPState(st), nc)
		}
	}
	for _, st := range []uint32{tcpStateESTABLISHED, tcpStateSYN_SENT, tcpStateCLOSE_WAIT, tcpStateTIME_WAIT} {
		if _, ok := netConnFromRow(v4row("10.0.0.9", 40000, "10.0.0.1", 443, st), false, false, nil, 0, 0); !ok {
			t.Errorf("state %s dropped, want a row", mapTCPState(st))
		}
	}
}

// The origin is who opened the connection, whatever its bytes did: the arrow
// moves with the byte ratio and must not decide it (#195).
func TestNetConnFromRowOrigin(t *testing.T) {
	for _, tc := range []struct {
		name           string
		origin         bpf.NetOrigin
		seenOnListener bool
		tx, rx         uint64
		want, wantDir  string
	}{
		// A client downloading: the old arrow read it as a caller.
		{"connect, downloading", bpf.NetOriginConnected, false, 100, 64 << 10, ConnOriginConnected, "←"},
		{"connect, idle", bpf.NetOriginConnected, false, 0, 0, ConnOriginConnected, "↔"},
		// A server pushing a response: the old arrow read it as a dependency.
		{"accept, uploading", bpf.NetOriginAccepted, false, 64 << 10, 100, ConnOriginAccepted, "→"},
		{"accept, idle", bpf.NetOriginAccepted, false, 0, 0, ConnOriginAccepted, "↔"},
		{"older than the capture, on a listener", bpf.NetOriginUnknown, true, 0, 0, ConnOriginAccepted, "↔"},
		{"older than the capture, elsewhere", bpf.NetOriginUnknown, false, 64 << 10, 0, "", "→"},
		// The program saw the connect; the rule is a rule, the open a measurement.
		{"connect beats the listener rule", bpf.NetOriginConnected, true, 0, 0, ConnOriginConnected, "↔"},
	} {
		s := v4row("10.0.0.9", 8080, "10.0.0.1", 51000, tcpStateESTABLISHED)
		s.Origin, s.TxBytes, s.RxBytes = tc.origin, tc.tx, tc.rx
		nc, ok := netConnFromRow(s, false, tc.seenOnListener, nil, 0, 0)
		if !ok {
			t.Fatalf("%s: no row", tc.name)
		}
		if nc.Origin != tc.want || nc.Dir != tc.wantDir {
			t.Errorf("%s: origin %q dir %s, want %q and %s", tc.name, nc.Origin, nc.Dir, tc.want, tc.wantDir)
		}
	}
}

// Two connections to one peer differ in their own endpoint, and the eBPF lane
// knows no fd (#195).
func TestNetConnFromRowIdentity(t *testing.T) {
	a, _ := netConnFromRow(v4row("10.0.0.9", 40000, "10.0.0.1", 5432, tcpStateESTABLISHED), false, false, nil, 0, 0)
	b, _ := netConnFromRow(v4row("10.0.0.9", 40001, "10.0.0.1", 5432, tcpStateESTABLISHED), false, false, nil, 0, 0)
	if a.Remote != b.Remote || a.Local == b.Local {
		t.Errorf("local %s / %s to %s / %s: want one remote and two locals", a.Local, b.Local, a.Remote, b.Remote)
	}
	if a.Local != "10.0.0.9:40000" || a.Remote != "10.0.0.1:5432" {
		t.Errorf("endpoints %s → %s", a.Local, a.Remote)
	}
	if a.FDKnown {
		t.Errorf("FDKnown on the eBPF lane, which never sees a descriptor")
	}
	v6 := bpf.NetSnapshot{Family: 10, State: tcpStateESTABLISHED,
		SAddr: net.ParseIP("fd00::9"), SPort: 40000, DAddr: net.ParseIP("fd00::1"), DPort: 443}
	if c, _ := netConnFromRow(v6, false, false, nil, 0, 0); c.Local != "[fd00::9]:40000" || c.Remote != "[fd00::1]:443" {
		t.Errorf("IPv6 endpoints %s → %s", c.Local, c.Remote)
	}
}

func endpoint(family uint16, ip string, port uint16) netEndpoint {
	e := netEndpoint{family: family, port: port}
	if family == 2 {
		copy(e.addr[:], net.ParseIP(ip).To4())
	} else {
		copy(e.addr[:], net.ParseIP(ip).To16())
	}
	return e
}

// An accepted connection is its listener's child: same family, same port, and
// an address the listener covers.
func TestListensOn(t *testing.T) {
	listeners := []netEndpoint{
		endpoint(2, "0.0.0.0", 8080),    // every IPv4 address
		endpoint(2, "127.0.0.1", 9090),  // loopback only
		endpoint(10, "::", 8443),        // dual stack: IPv6 and v4-mapped
		endpoint(10, "fd00::9", 7070),   // one IPv6 address
		endpoint(10, "::", 8080),        // IPv6 beside the IPv4 :8080 (V6ONLY)
		endpoint(2, "10.0.0.9", 0xffff), // a high port, to show the port is compared
	}
	for _, tc := range []struct {
		name  string
		local netEndpoint
		want  bool
	}{
		{"on the IPv4 wildcard", endpoint(2, "10.0.0.9", 8080), true},
		{"on the loopback listener", endpoint(2, "127.0.0.1", 9090), true},
		{"another address, same port as a bound listener", endpoint(2, "10.0.0.9", 9090), false},
		{"v4-mapped, on the dual-stack listener", endpoint(10, "::ffff:10.0.0.9", 8443), true},
		{"IPv4 family on an IPv6-only port", endpoint(2, "10.0.0.9", 8443), false},
		{"on the one IPv6 address", endpoint(10, "fd00::9", 7070), true},
		{"another IPv6 address", endpoint(10, "fd00::8", 7070), false},
		{"an ephemeral port", endpoint(2, "10.0.0.9", 40000), false},
	} {
		if got := listensOn(listeners, tc.local); got != tc.want {
			t.Errorf("%s: listensOn = %v, want %v", tc.name, got, tc.want)
		}
	}
	if listensOn(nil, endpoint(2, "10.0.0.9", 8080)) {
		t.Error("no listeners: want false")
	}
}

// Which side stopped reading (#229): the windows and queues come from the
// socket iterator's record, the times from its stamps and the measured tick,
// and the time waited on the peer's window from the row plus what the
// chronograph gained since the row's last sample.
func TestNetWindowsOf(t *testing.T) {
	const tick = 4e6 // 250Hz
	// Sequence numbers and jiffies near their wrap, so a subtraction that
	// is not done in 32 bits fails.
	sock := &bpf.NetSock{
		RcvNxt: 100, CopiedSeq: 0xffffff00, // 356 unread across the wrap
		RcvWup: 0xfffffff0, RcvWnd: 0x74, // the edge offered is rcv_nxt across the wrap: full
		SndWnd: 0, SndNxt: 0xfffffff0, WriteSeq: 0x20, // 48 unsent
		Jiffies: 1<<32 + 10, LrcvTime: 0xfffffffa, // 16 ticks since the last data
		ChronoType: bpf.NetChronoRwndLimited, ChronoStart: 0xfffffff6, ChronoRwnd: 100, // waiting 20 ticks
	}
	row := bpf.NetSnapshot{Sampled: true, RwndJ: 50, RwndSeen: 110}
	w := netWindowsOf(row, sock, tick)
	if !w.WindowsRead || w.UnreadBytes != 356 || w.UnsentBytes != 48 || w.RecvWindow != 0 || w.SendWindow != 0 {
		t.Errorf("windows and queues: %+v, want 356 unread, 48 unsent, both windows 0", w)
	}
	if !w.RecvFull || w.RecvFullMs != 64 || !w.SendWaiting || w.SendWaitMs != 80 {
		t.Errorf("full %v %.0fms, waiting %v %.0fms; want 16 and 20 ticks at 4ms", w.RecvFull, w.RecvFullMs, w.SendWaiting, w.SendWaitMs)
	}
	// The chronograph reads 100 + 20 = 120; the row counted 50 up to 110.
	if !w.RwndMeasured || w.RwndLimitedMs != 240 {
		t.Errorf("rwnd %v %.0fms, want (50 + 10) ticks: 240ms", w.RwndMeasured, w.RwndLimitedMs)
	}

	// An open window is not full, and an idle chronograph is no wait.
	open := *sock
	open.RcvWnd, open.ChronoType = 0x74+0xf0, 1
	if w := netWindowsOf(row, &open, tick); w.RecvWindow != 0xf0 || w.RecvFull || w.SendWaiting || w.RwndLimitedMs != 200 {
		t.Errorf("open: %+v, want a window of 240 bytes, nothing full or waiting, and the row's 50 ticks", w)
	}

	// Not sampled: from 0 when the open was seen, no baseline when not.
	if w := netWindowsOf(bpf.NetSnapshot{Origin: bpf.NetOriginConnected}, sock, tick); !w.RwndMeasured || w.RwndLimitedMs != 480 {
		t.Errorf("opened in the capture, not sampled: %v %.0fms, want the chronograph's 120 ticks", w.RwndMeasured, w.RwndLimitedMs)
	}
	if w := netWindowsOf(bpf.NetSnapshot{}, sock, tick); w.RwndMeasured {
		t.Errorf("no open seen, not sampled: %.0fms, want absent", w.RwndLimitedMs)
	}

	// A chronograph read torn behind the row's last sample adds nothing.
	torn := *sock
	torn.ChronoType = 0
	if w := netWindowsOf(row, &torn, tick); w.RwndLimitedMs != 200 {
		t.Errorf("torn: %.0fms, want the row's 50 ticks", w.RwndLimitedMs)
	}

	// No tick yet: the windows, and no time.
	if w := netWindowsOf(row, sock, 0); !w.WindowsRead || w.RecvFull || w.SendWaiting || w.RwndMeasured {
		t.Errorf("no tick: %+v, want the windows alone", w)
	}
	// No iterator: the row's own count, and no window.
	if w := netWindowsOf(row, nil, tick); w.WindowsRead || !w.RwndMeasured || w.RwndLimitedMs != 200 {
		t.Errorf("no iterator: %+v, want the row's 50 ticks and no window", w)
	}
}

// The backlog of the last send, dated; a row with no send has none, not 0 (#249).
func TestSendBacklog(t *testing.T) {
	s := v4row("10.0.0.9", 40000, "10.0.0.1", 5432, tcpStateESTABLISHED)
	if c, _ := netConnFromRow(s, false, false, nil, 0, 9e9); c.BacklogRead {
		t.Errorf("no send: %+v", c.SendBacklog)
	}
	s.BacklogNs, s.NotSent, s.WmemQueued = 7e9, 100, 900
	want := SendBacklog{BacklogRead: true, NotSentBytes: 100, WmemQueuedBytes: 900, BacklogAgeMs: 2000}
	if c, _ := netConnFromRow(s, false, false, nil, 0, 9e9); c.SendBacklog != want {
		t.Errorf("= %+v, want %+v", c.SendBacklog, want)
	}
	// A send while the rows were read is no older than the reading.
	if c, _ := netConnFromRow(s, false, false, nil, 0, 6e9); c.BacklogAgeMs != 0 || !c.BacklogRead {
		t.Errorf("read after the clock: %+v", c.SendBacklog)
	}
}
