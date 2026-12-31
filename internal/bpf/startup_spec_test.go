package bpf

import (
	"testing"
	"unsafe"
)

// The sizes of the program's structs, its trailing padding included.
func TestStartupLayouts(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"su_mark", unsafe.Sizeof(StartupMark{}), 40},
		{"su_window", unsafe.Sizeof(StartupWindow{}), 248},
		{"su_peer_key", unsafe.Sizeof(StartupPeerKey{}), 20},
		{"su_peer", unsafe.Sizeof(StartupPeer{}), 224},
		{"su_thread", unsafe.Sizeof(startupThread{}), 56},
		{"su_time", unsafe.Sizeof(startupTime{}), 384},
		{"su_sock", unsafe.Sizeof(startupSock{}), 40},
		{"su_win_peer", unsafe.Sizeof(startupWinPeer{}), 24},
		{"su_endpoint", unsafe.Sizeof(startupEndpoint{}), 24},
		{"su_file_key", unsafe.Sizeof(startupFileKey{}), 8},
		{"su_open", unsafe.Sizeof(startupOpen{}), 16},
		{"su_path_key", unsafe.Sizeof(startupPathKey{}), 260},
		{"su_counts", unsafe.Sizeof(NodeStartupCounts{}), 32},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d bytes, want %d", c.name, c.got, c.want)
		}
	}
}

func TestStartupSpreadAndOpenIntervals(t *testing.T) {
	r := StartupReading{EndNs: 1000, Waits: map[OffCPUClass]StartupPhases{}, Peers: map[StartupPeerKey]StartupPeer{}}
	// The last two milestones a few nanoseconds apart, and written in the
	// other order: the sum is what matters, and it holds.
	r.Window.MarkNs = [StartupMarks]uint64{100, 300, 605, 600}
	db := StartupPeerKey{Port: 5432, Proto: 6}
	r.addOpen(startupThread{Since: 50, State: startupOnCPU})
	r.addOpen(startupThread{Since: 200, State: startupRunnable})
	r.addOpen(startupThread{Since: 700, State: startupAsleep, Class: 9, Peer: db})
	r.addOpen(startupThread{Since: 1200, State: startupAsleep, Class: 9}) // after the end
	if r.OnCPU.Sum() != 900 || r.OnCPU[0] != 200 || r.OnCPU[1] != 300 {
		t.Errorf("on CPU from before the first milestone: %v, want 900 from it on", r.OnCPU)
	}
	if r.Runnable.Sum() != 800 || r.Runnable[0] != 100 {
		t.Errorf("runnable: %v", r.Runnable)
	}
	if w := r.Waits[9]; w.Sum() != 300 || w != r.Peers[db].Blocked || r.Peers[db].FirstNs != 700 {
		t.Errorf("asleep: %v, its peer %+v", w, r.Peers[db])
	}

	// With peers lost, one with no row is one of them.
	r.Window.LostPeers = 1
	r.addOpen(startupThread{Since: 900, State: startupAsleep, Class: 9, Peer: StartupPeerKey{Port: 1, Proto: 6}})
	if len(r.Peers) != 1 || r.Waits[9].Sum() != 400 {
		t.Errorf("a lost peer: %d rows, %v", len(r.Peers), r.Waits[9])
	}

	r.addConnecting(startupSock{StartNs: 400, Peer: db})
	r.addConnecting(startupSock{StartNs: 400, Peer: db, Established: 1})
	r.addConnecting(startupSock{StartNs: 400, Peer: StartupPeerKey{Port: 2}})
	if got := r.Peers[db].ConnectNs; got != 600 || len(r.Peers) != 1 {
		t.Errorf("connecting: %d, want 600; %d rows", got, len(r.Peers))
	}
}

// A prefix is one slot's: the slot is in the key before it, and in its length.
func TestStartupPath(t *testing.T) {
	k := startupPath(3, "/etc/")
	if k.PrefixLen != 32+40 || k.Slot != 3 || string(k.Path[:6]) != "/etc/\x00" {
		t.Errorf("prefix %d, slot %d, path %q", k.PrefixLen, k.Slot, k.Path[:6])
	}
}
