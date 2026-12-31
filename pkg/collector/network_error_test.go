package collector

import (
	"slices"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

func TestNetErrKind(t *testing.T) {
	cases := map[uint32]string{
		bpf.NetErrRefused:          "refused",
		bpf.NetErrReset:            "reset",
		bpf.NetErrRetransmit:       "retransmit",
		bpf.NetErrTimeout:          "timeout",
		bpf.NetErrUnreachable:      "unreachable",
		bpf.NetErrAbandoned:        "abandoned",
		bpf.NetErrError:            "error",
		bpf.NetErrResetSent:        "reset_sent",
		bpf.NetErrSynackRetransmit: "synack_retransmit",
		99:                         "?",
	}
	for code, want := range cases {
		if got := netErrKind(code); got != want {
			t.Errorf("netErrKind(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestFormatRemote(t *testing.T) {
	tests := []struct {
		name   string
		addr   [16]byte
		port   uint16
		family uint16
		want   string
	}{
		{
			name:   "ipv4",
			addr:   [16]byte{10, 0, 1, 5},
			port:   5432,
			family: 2,
			want:   "10.0.1.5:5432",
		},
		{
			name:   "ipv6 loopback",
			addr:   [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
			port:   443,
			family: 10,
			want:   "[::1]:443",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatRemote(tt.addr, tt.port, tt.family); got != tt.want {
				t.Errorf("formatRemote = %q, want %q", got, tt.want)
			}
		})
	}
}

func rec(kind uint32, dport uint16, retransmits uint32, detailNs uint64) bpf.NetErrorRecord {
	r := bpf.NetErrorRecord{Kind: kind, Retransmits: retransmits, DetailNs: detailNs,
		IdleNs: bpf.NetNsUnknown, SendGapNs: bpf.NetNsUnknown}
	r.Key.DAddr = [16]byte{10, 0, 1, 5}
	r.Key.SAddr = [16]byte{10, 0, 0, 9}
	r.Key.DPort, r.Key.SPort, r.Key.Family = dport, 40000, 2
	return r
}

func TestDecodeNetError(t *testing.T) {
	ts := time.Unix(1700000000, 0)

	t.Run("refused carries latency-to-RST, the errno and the handshake", func(t *testing.T) {
		r := rec(bpf.NetErrRefused, 5432, 0, 1_500_000)
		r.Err, r.Flags = 111, bpf.NetEvHandshake
		ne := decodeNetError(ts, r, nil)
		if ne.Kind != "refused" || ne.Phase != "handshake" || ne.Errno != "ECONNREFUSED" {
			t.Errorf("Kind %q Phase %q Errno %q", ne.Kind, ne.Phase, ne.Errno)
		}
		if ne.Remote != "10.0.1.5:5432" || ne.Local != "10.0.0.9:40000" {
			t.Errorf("Remote = %q, Local = %q", ne.Remote, ne.Local)
		}
		if ne.DetailMs != 1.5 || ne.IdleMs != nil || ne.SendGapMs != nil || ne.Reason != "" {
			t.Errorf("DetailMs %v IdleMs %v SendGapMs %v Reason %q", ne.DetailMs, ne.IdleMs, ne.SendGapMs, ne.Reason)
		}
		if !ne.Timestamp.Equal(ts) {
			t.Errorf("Timestamp = %v, want %v", ne.Timestamp, ts)
		}
	})

	t.Run("retransmit carries running count, zero detail", func(t *testing.T) {
		ne := decodeNetError(ts, rec(bpf.NetErrRetransmit, 5432, 7, 0), nil)
		if ne.Kind != "retransmit" || ne.Retransmits != 7 || ne.DetailMs != 0 || ne.Errno != "" {
			t.Errorf("%+v", ne)
		}
	})

	// The phase after the handshake is the silence: before the unanswered
	// send when there was one, since the last byte otherwise.
	t.Run("phase", func(t *testing.T) {
		for _, c := range []struct {
			name      string
			idle, gap uint64
			want      string
		}{
			{"a reset 2.5s into silence, nothing sent", 2_500_000_000, bpf.NetNsUnknown, "after_idle"},
			{"a reset answering a send after 45s of silence", 3_000_000, 45_000_000_000, "after_idle"},
			{"a reset answering a send on a busy connection", 3_000_000, 200_000_000, "established"},
			{"a busy connection, nothing sent", 300_000_000, bpf.NetNsUnknown, "established"},
			{"no start for the silence", bpf.NetNsUnknown, bpf.NetNsUnknown, "established"},
		} {
			r := rec(bpf.NetErrReset, 443, 0, 0)
			r.IdleNs, r.SendGapNs = c.idle, c.gap
			if got := decodeNetError(ts, r, nil).Phase; got != c.want {
				t.Errorf("%s: %q, want %q", c.name, got, c.want)
			}
		}
	})

	t.Run("a reset after an idle send", func(t *testing.T) {
		r := rec(bpf.NetErrReset, 443, 0, 60_000_000_000)
		r.Err, r.Flags, r.IdleNs, r.SendGapNs = 104, bpf.NetEvAfterSend, 2_000_000, 45_000_000_000
		ne := decodeNetError(ts, r, nil)
		if !ne.AfterSend || ne.Errno != "ECONNRESET" || ne.IdleMs == nil || *ne.IdleMs != 2 ||
			ne.SendGapMs == nil || *ne.SendGapMs != 45000 {
			t.Errorf("%+v", ne)
		}
	})

	// The reason is the running kernel's name, its number where the kernel
	// has no name for it, and unsupported where the event carries none.
	t.Run("reset_sent reasons", func(t *testing.T) {
		names := map[uint32]string{0: "not_specified", 11: "tcp_abort_on_close"}
		for _, c := range []struct {
			code  uint32
			names map[uint32]string
			want  string
		}{
			{11, names, "tcp_abort_on_close"},
			{0, names, "not_specified"},
			{31, names, "31"},
			{bpf.NetResetReasonUnsupported, names, "unsupported_kernel"},
			{11, nil, "unsupported_kernel"},
		} {
			r := rec(bpf.NetErrResetSent, 443, 0, 0)
			r.Reason = c.code
			if got := decodeNetError(ts, r, c.names).Reason; got != c.want {
				t.Errorf("reason %d: %q, want %q", c.code, got, c.want)
			}
		}
		if got := decodeNetError(ts, rec(bpf.NetErrReset, 443, 0, 0), names).Reason; got != "" {
			t.Errorf("a reset received has no reason: %q", got)
		}
	})
}

func TestPeerIdleNames(t *testing.T) {
	raw := []bpf.NetPeerIdle{{Family: 2, Addr: [16]byte{10, 0, 1, 5}}, {Family: 10, Addr: [16]byte{15: 1}}}
	raw[0].Reset[3] = 2
	got := peerIdle(raw)
	if len(got) != 2 || got[0].Peer != "10.0.1.5" || got[1].Peer != "::1" || got[0].Reset[3] != 2 {
		t.Fatalf("%+v", got)
	}
	if peerIdle(nil) != nil {
		t.Error("no peer is no list")
	}
}

// What the hooks did not attach for is nil, never 0 (#236).
func TestAcceptPortsMeasured(t *testing.T) {
	raw := []bpf.NetAcceptPort{{Port: 81, Accepted: 1}, {Port: 80, Accepted: 2, FullSYN: 3, FullACK: 4, Late: 5, LateAnswered: 6, LateCompleted: 7}}
	got := acceptPorts(raw, true, true)
	if got[0].Port != 80 || *got[0].QueueFullSYN != 3 || *got[0].QueueFullACK != 4 || *got[0].Late != 5 || *got[0].LateAnswered != 6 || *got[0].LateCompleted != 7 || *got[1].Late != 0 {
		t.Errorf("all measured: %+v", got)
	}
	if p := acceptPorts(raw, false, true)[0]; p.QueueFullSYN != nil || p.QueueFullACK != nil || p.Late == nil || p.LateCompleted != nil {
		t.Errorf("with no kprobe, whether one completed is not seen: %+v", p)
	}
	if p := acceptPorts(raw, true, false)[0]; p.QueueFullSYN == nil || p.Late != nil || p.LateCompleted != nil {
		t.Errorf("with no tracepoint: %+v", p)
	}
}

func TestNoListener(t *testing.T) {
	got := noListener([]bpf.NetNoListener{
		{Port: 81, Client: bpf.NodeClientNode, Listened: true, Count: 1},
		{Port: 80, Client: bpf.NodeClientOther, Count: 5},
		{Port: 80, Client: bpf.NodeClientItself, Count: 1},
		{Port: 82, Client: bpf.NodeClientUnknown, Count: 1}}, 3)
	want := []NoListenerPort{{80, ClientOther, false, 5}, {80, ClientItself, false, 1}, {81, ClientHost, true, 1}, {82, "", false, 1}}
	if got.Total != 11 || got.Unkept != 3 || !slices.Equal(got.Ports, want) {
		t.Errorf("got %+v, want 11, 3 with no row, %v", got, want)
	}
}
