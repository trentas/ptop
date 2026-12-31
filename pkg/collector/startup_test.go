package collector

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// Every kind of wait, and the one category it is in.
func TestStartupCategories(t *testing.T) {
	const noSyscall = 0xffff
	table := syscallTable("amd64")
	nr := func(name string) bpf.OffCPUClass {
		i := slices.Index(table, name)
		if i < 0 {
			t.Fatalf("no %s in the table", name)
		}
		return bpf.OffCPUClassified | bpf.OffCPUClass(i)
	}
	for _, c := range []struct {
		what  string
		class bpf.OffCPUClass
		of    func(*StartupTime) *uint64
	}{
		{"connect to an address", nr("connect") | bpf.StartupWaitInet, func(t *StartupTime) *uint64 { return &t.Network }},
		{"connect to a unix socket", nr("connect"), func(t *StartupTime) *uint64 { return &t.Other.LocalSocket }},
		{"poll of one socket", nr("poll") | bpf.StartupWaitInet, func(t *StartupTime) *uint64 { return &t.Network }},
		{"poll of several", nr("poll"), func(t *StartupTime) *uint64 { return &t.Other.Poll }},
		{"poll of a listener", nr("poll") | bpf.StartupWaitInet | bpf.StartupWaitListening, func(t *StartupTime) *uint64 { return &t.Other.Accept }},
		{"accept", nr("accept4") | bpf.StartupWaitInet | bpf.StartupWaitListening, func(t *StartupTime) *uint64 { return &t.Other.Accept }},
		{"accept on a unix socket", nr("accept4"), func(t *StartupTime) *uint64 { return &t.Other.LocalSocket }},
		{"epoll_wait", nr("epoll_wait"), func(t *StartupTime) *uint64 { return &t.Other.Poll }},
		{"nanosleep", nr("nanosleep"), func(t *StartupTime) *uint64 { return &t.Sleeping }},
		{"futex", nr("futex"), func(t *StartupTime) *uint64 { return &t.Other.Lock }},
		{"a file's read, in I/O wait", nr("openat") | bpf.OffCPUFlagIOWait, func(t *StartupTime) *uint64 { return &t.Disk }},
		{"wait4", nr("wait4"), func(t *StartupTime) *uint64 { return &t.Other.Child }},
		{"vfork", nr("vfork"), func(t *StartupTime) *uint64 { return &t.Other.Child }},
		{"stopped inside wait4", nr("wait4") | bpf.OffCPUFlagStopped, func(t *StartupTime) *uint64 { return &t.Other.Other }},
		{"pause", nr("pause"), func(t *StartupTime) *uint64 { return &t.Other.Other }},
		{"a page fault", bpf.OffCPUClassified | noSyscall, func(t *StartupTime) *uint64 { return &t.Other.Fault }},
		{"a class of 0", 0, func(t *StartupTime) *uint64 { return &t.Unclassified }},
	} {
		var got, want StartupTime
		got.chargeStartupWait(c.class, table, 7)
		*c.of(&want) = 7
		if got != want {
			t.Errorf("%s: %+v, want %+v", c.what, got, want)
		}
		if got.Sum() != 7 {
			t.Errorf("%s: %d of 7 ns in the categories", c.what, got.Sum())
		}
	}
}

func peerKey(proto uint16, last byte, port uint16) bpf.StartupPeerKey {
	return bpf.StartupPeerKey{Addr: [16]byte{10: 0xff, 11: 0xff, 12: 10, 15: last}, Port: port, Proto: proto}
}

func TestStartupDocument(t *testing.T) {
	const t0 = 1_000_000
	r := bpf.StartupReading{
		EndNs: t0 + 900,
		Marks: []bpf.StartupMark{
			{TsNs: t0, Kind: bpf.StartupMarkExec, TGID: 7, Comm: [16]byte{'s', 'h'}},
			{TsNs: t0 + 100, Kind: bpf.StartupMarkConnect, TGID: 7, Comm: [16]byte{'a', 'p', 'p'}},
			{TsNs: t0 + 600, Kind: bpf.StartupMarkListen, TGID: 7, Port: 80},
		},
		OnCPU: bpf.StartupPhases{100, 50, 10},
		Waits: map[bpf.OffCPUClass]bpf.StartupPhases{
			bpf.OffCPUClassified | bpf.OffCPUClass(slices.Index(syscallTable("amd64"), "connect")) | bpf.StartupWaitInet: {0, 450, 290},
		},
		Peers: map[bpf.StartupPeerKey]bpf.StartupPeer{
			peerKey(6, 1, 5432): {Blocked: bpf.StartupPhases{0, 400, 200}, FirstNs: t0 + 100, Attempts: 3, Refused: 1, Established: 1, Retries: 1},
			peerKey(6, 2, 6379): {Blocked: bpf.StartupPhases{0, 40}, FirstNs: t0 + 300, Attempts: 1, Established: 1},
			// A connection it accepted, or was handed: no dependency.
			peerKey(6, 3, 40000): {Blocked: bpf.StartupPhases{0, 0, 90}},
			peerKey(17, 4, 53):   {Blocked: bpf.StartupPhases{0, 10}, FirstNs: t0 + 50},
		},
	}
	r.Window.MarkNs = [bpf.StartupMarks]uint64{t0, t0 + 100, t0 + 600}
	r.Window.Marks, r.Window.Listens = 3, 1
	r.Window.EndWhy, r.Window.EndPort = bpf.StartupEndAccept, 80

	d := startupDocument(r, time.Second, syscallTable("amd64"), 2)
	if d.End != StartupAccepted || d.Duration != 900 || d.NoAccept != 0 || d.Exit != nil {
		t.Errorf("end %v after %v, no accept %v, exit %v", d.End, d.Duration, d.NoAccept, d.Exit)
	}
	if n := len(d.Milestones); n != 4 || d.Milestones[3] != (StartupMilestone{Kind: StartupMilestoneFirstAccept, Offset: 900, Port: 80}) || d.Milestones[1].Comm != "app" {
		t.Errorf("milestones: %+v", d.Milestones)
	}
	var wall time.Duration
	var sum uint64
	for _, p := range d.Phases {
		wall += p.Wall
		sum += p.Time.Sum()
	}
	if wall != d.Duration || sum != d.Total.Sum() || sum != 900 {
		t.Errorf("phases of %v and %d, the window %v and %d", wall, sum, d.Duration, d.Total.Sum())
	}
	if len(d.Dependencies) != 2 || d.OmittedDependencies != 1 || d.Dependencies[0].Address != "10.0.0.1:5432" ||
		d.Dependencies[0].Pending != 1 || d.Dependencies[0].Waited != 600 || d.Dependencies[1].Address != "10.0.0.2:6379" {
		t.Errorf("dependencies: %+v, %d omitted", d.Dependencies, d.OmittedDependencies)
	}
	// Omitted from the list is not without an address: only the accepted
	// connection's wait is.
	if got := d.Total.NetworkUnattributed; got != 90 {
		t.Errorf("unattributed: %d, want 90", got)
	}
	if p := d.Phases[1].Peers; len(p) != 2 || p[0] != (StartupPeerWait{"10.0.0.1:5432", 400}) {
		t.Errorf("the second phase's waits: %+v", p)
	}

	// The same start, given up on, and one that exited without a listener.
	r.Window.EndWhy, r.Window.EndPort = 0, 0
	if d = startupDocument(r, time.Second, syscallTable("amd64"), 8); d.End != StartupDeadline || d.NoAccept != StartupNoConnection || len(d.Milestones) != 3 {
		t.Errorf("deadline: %v, %v, %d milestones", d.End, d.NoAccept, len(d.Milestones))
	}
	r.Window.EndWhy, r.Window.ExitCode, r.Window.Listens = bpf.StartupEndExit, 2<<8, 0
	if d = startupDocument(r, time.Second, syscallTable("amd64"), 8); d.End != StartupExited || d.NoAccept != StartupNoListener || d.Exit == nil || d.Exit.Status != 2 {
		t.Errorf("exit: %v, %v, %+v", d.End, d.NoAccept, d.Exit)
	}
}

func TestStartupWindowDefault(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{0: StartupDefaultWindow, time.Second: time.Second, time.Hour: StartupMaxWindow} {
		if got := startupWindow(SetConfig{StartupWindow: in}); got != want {
			t.Errorf("%v: %v, want %v", in, got, want)
		}
	}
}

// Only a command has a start, and every other scope says so.
func TestStartupNeedsACommand(t *testing.T) {
	if _, ok := cgroupUnsupported[SubsystemStartup]; !ok {
		t.Error("cgroup scope does not say why it has no startup")
	}
	if _, ok := treeUnsupported()[SubsystemStartup]; ok {
		t.Error("a command's tree says it has no startup")
	}
}

func TestStartupFiles(t *testing.T) {
	got := startupFiles(map[bpf.StartupFile]bpf.StartupFileCount{
		{Class: bpf.PathClassVolume}:               {Opens: 3, Bytes: 100},
		{Class: bpf.PathClassVolume, Err: 13}:      {Opens: 1},
		{Class: bpf.PathClassVolume, Err: 2}:       {Opens: 5},
		{Class: bpf.PathClassOther, Err: 2}:        {Opens: 4},
		{Class: bpf.PathClassUnclassified, Err: 0}: {Bytes: 7},
	})
	want := []StartupFiles{
		{Class: "volume", Opens: 3, Read: 100, Failed: []StartupOpenFailure{{"ENOENT", 5}, {"EACCES", 1}}},
		{Class: "other", Failed: []StartupOpenFailure{{"ENOENT", 4}}},
		{Class: "unclassified", Read: 7}, // opened before the start
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}
