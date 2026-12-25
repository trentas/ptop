package collector

import (
	"testing"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// nrOf is the number a syscall has in table, for planting a class.
func nrOf(t *testing.T, table []string, name string) int {
	t.Helper()
	for i, n := range table {
		if n == name {
			return i
		}
	}
	t.Fatalf("%s is not in the table", name)
	return 0
}

// class builds what the classifier writes: a syscall (-1 for none), an fd
// class, and flags.
func class(nr int, fd uint32, flags bpf.OffCPUClass) bpf.OffCPUClass {
	c := bpf.OffCPUClassified | flags | bpf.OffCPUClass(fd)<<16
	if nr < 0 {
		return c | 0xffff
	}
	return c | bpf.OffCPUClass(nr)
}

// TestOffCPUReasonTable pins every row of the table, in its order: a row that
// moves raises OffCPUReasonsVersion.
func TestOffCPUReasonTable(t *testing.T) {
	if OffCPUReasonsVersion != 1 {
		t.Fatalf("OffCPUReasonsVersion = %d: update this table with the change that raised it", OffCPUReasonsVersion)
	}
	for _, tc := range []struct {
		syscall                     string
		fd                          uint32
		iowait, uninterrupt, stoppd bool
		want                        OffCPUReason
	}{
		// A stop beats everything, the syscall included.
		{"read", bpf.FdClassSocket, false, false, true, OffCPUOther},
		{"", 0, true, true, true, OffCPUOther},
		// Outside a syscall: a fault, I/O wait or not.
		{"", 0, false, false, false, OffCPUFault},
		{"", 0, true, true, false, OffCPUFault},
		// The kernel's I/O wait flag beats the syscall.
		{"futex", 0, true, false, false, OffCPUDisk},
		{"read", bpf.FdClassSocket, true, false, false, OffCPUDisk},
		{"futex", 0, false, false, false, OffCPULock},
		{"futex_waitv", 0, false, false, false, OffCPULock},
		{"futex_wait", 0, false, false, false, OffCPULock},
		{"epoll_pwait", 0, false, false, false, OffCPUPoll},
		{"epoll_wait", 0, false, false, false, OffCPUPoll},
		{"epoll_pwait2", 0, false, false, false, OffCPUPoll},
		{"ppoll", 0, false, false, false, OffCPUPoll},
		{"pselect6", 0, false, false, false, OffCPUPoll},
		{"nanosleep", 0, false, false, false, OffCPUSleep},
		{"clock_nanosleep", 0, false, false, false, OffCPUSleep},
		{"accept4", 0, false, false, false, OffCPUNet},
		{"connect", 0, false, false, false, OffCPUNet},
		{"recvfrom", 0, false, false, false, OffCPUNet},
		{"sendmsg", 0, false, false, false, OffCPUNet},
		{"fsync", 0, false, false, false, OffCPUDisk},
		{"fdatasync", 0, false, false, false, OffCPUDisk},
		{"msync", 0, false, false, false, OffCPUDisk},
		// The read/write family by the fd it waits on.
		{"read", bpf.FdClassSocket, false, false, false, OffCPUNet},
		{"writev", bpf.FdClassSocket, false, false, false, OffCPUNet},
		{"pread64", bpf.FdClassFile, false, true, false, OffCPUDisk},
		{"read", bpf.FdClassFile, false, false, false, OffCPUOther},
		{"read", bpf.FdClassPipe, false, false, false, OffCPUOther},
		{"read", bpf.FdClassAnon, false, false, false, OffCPUOther},
		{"read", bpf.FdClassChar, false, true, false, OffCPUOther},
		// Anything else.
		{"wait4", 0, false, false, false, OffCPUOther},
		{"rt_sigtimedwait", 0, false, false, false, OffCPUOther},
		{"pause", 0, false, false, false, OffCPUOther},
	} {
		got := offCPUReason(tc.syscall, tc.fd, tc.iowait, tc.uninterrupt, tc.stoppd)
		if got != tc.want {
			t.Errorf("offCPUReason(%q, fd %d, iowait %v, D %v, stopped %v) = %s, want %s",
				tc.syscall, tc.fd, tc.iowait, tc.uninterrupt, tc.stoppd, got, tc.want)
		}
	}
}

func TestOffCPUClassReason(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		table := syscallTable(arch)
		futex := nrOf(t, table, "futex")
		read := nrOf(t, table, "read")
		for _, tc := range []struct {
			name    string
			c       bpf.OffCPUClass
			want    OffCPUReason
			syscall string
		}{
			{"not the classifier's", 0, OffCPUUnclassified, ""},
			{"the overflow key", bpf.OffCPUClassFull, OffCPUUnclassified, ""},
			{"a futex", class(futex, 0, 0), OffCPULock, "futex"},
			{"a socket read", class(read, bpf.FdClassSocket, 0), OffCPUNet, "read"},
			{"a file read in D", class(read, bpf.FdClassFile, bpf.OffCPUFlagUninterruptible), OffCPUDisk, "read"},
			{"a fault", class(-1, 0, 0), OffCPUFault, ""},
			{"a fault in I/O wait", class(-1, 0, bpf.OffCPUFlagIOWait), OffCPUFault, ""},
			{"a stop in a futex", class(futex, 0, bpf.OffCPUFlagStopped), OffCPUOther, "futex"},
		} {
			r, name := classReason(tc.c, table)
			if r != tc.want || name != tc.syscall {
				t.Errorf("%s/%s: classReason(%#x) = %s %q, want %s %q", arch, tc.name, uint32(tc.c), r, name, tc.want, tc.syscall)
			}
		}
	}
}

func TestParseProcSyscall(t *testing.T) {
	for _, tc := range []struct {
		line          string
		nr            int
		arg0          uint64
		inSyscall, ok bool
	}{
		{"running", 0, 0, false, false},
		{"", 0, 0, false, false},
		{"garbage", 0, 0, false, false},
		{"-1 0xffffc0a0 0x4011a8", 0, 0, false, true},
		{"63 0x3 0xc000123000 0x1000 0x0 0x0 0x0 0xffffd0 0x401000", 63, 3, true, true},
		{"98 0x4ba1c8 0x80 0x0 0x0 0x0 0x0 0xffffd0 0x401000\n", 98, 0x4ba1c8, true, true},
		{"63", 0, 0, false, false},
		{"63 0xzz", 0, 0, false, false},
	} {
		nr, arg0, in, ok := parseProcSyscall(tc.line)
		if nr != tc.nr || arg0 != tc.arg0 || in != tc.inSyscall || ok != tc.ok {
			t.Errorf("parseProcSyscall(%q) = %d %#x %v %v, want %d %#x %v %v",
				tc.line, nr, arg0, in, ok, tc.nr, tc.arg0, tc.inSyscall, tc.ok)
		}
	}
}

func TestFDClassOfLink(t *testing.T) {
	for _, tc := range []struct {
		link string
		mode uint32
		want uint32
	}{
		{"socket:[1234]", 0, bpf.FdClassSocket},
		{"pipe:[99]", 0, bpf.FdClassPipe},
		{"anon_inode:[eventfd]", 0, bpf.FdClassAnon},
		{"/var/log/x.log", 0o100644, bpf.FdClassFile},
		{"/dev/null", 0o020666, bpf.FdClassChar},
		{"/dev/sda", 0o060660, bpf.FdClassOther},
		{"/gone (deleted)", 0, 0},
	} {
		if got := fdClassOfLink(tc.link, tc.mode); got != tc.want {
			t.Errorf("fdClassOfLink(%q, %o) = %d, want %d", tc.link, tc.mode, got, tc.want)
		}
	}
}

// fakeFrames resolves addresses from a fixed table.
func fakeFrames(m map[uint64]symbol.Frame) func(uint64) symbol.Frame {
	return func(a uint64) symbol.Frame { return m[a] }
}

func TestPickOffCPUSite(t *testing.T) {
	frames := map[uint64]symbol.Frame{
		0x10: {Func: "__libc_read", Module: "/usr/lib/libc.so.6"},
		0x20: {Func: "read_config", Module: "/srv/app", File: "app.c", Line: 12},
		0x30: {Func: "main", Module: "/srv/app"},
		0x40: {Func: "internal/runtime/syscall/linux.Syscall6", Module: "/srv/goapp"},
		0x50: {Func: "syscall.read", Module: "/srv/goapp"},
		0x60: {Func: "internal/poll.(*FD).Read", Module: "/srv/goapp"},
		0x70: {Func: "main.handle", Module: "/srv/goapp", File: "main.go", Line: 40},
		0x80: {Func: "runtime.netpoll", Module: "/srv/goapp"},
		0x90: {Func: "runtime.findRunnable", Module: "/srv/goapp"},
	}
	resolve := fakeFrames(frames)
	for _, tc := range []struct {
		name  string
		stack []uint64
		addr  uint64
		fn    string
	}{
		{"C: past libc", []uint64{0x10, 0x20, 0x30}, 0x20, "read_config"},
		{"Go: past the syscall packages and internal/poll", []uint64{0x40, 0x50, 0x60, 0x70}, 0x70, "main.handle"},
		{"all runtime: the leaf address, no frame", []uint64{0x40, 0x80, 0x90}, 0x40, ""},
		{"zeros skipped", []uint64{0, 0x10, 0x20}, 0x20, "read_config"},
		{"empty", nil, 0, ""},
	} {
		got := pickOffCPUSite(tc.stack, resolve)
		if got.addr != tc.addr || got.frame.Func != tc.fn {
			t.Errorf("%s: picked %#x %q, want %#x %q", tc.name, got.addr, got.frame.Func, tc.addr, tc.fn)
		}
	}
	// Without a symbolizer the leaf is all there is.
	if got := pickOffCPUSite([]uint64{0x10, 0x20}, nil); got.addr != 0x10 || got.frame.Func != "" {
		t.Errorf("no resolver: picked %#x %q, want the leaf with no frame", got.addr, got.frame.Func)
	}
}

func TestFoldOffCPU(t *testing.T) {
	table := syscallTable("arm64")
	read := nrOf(t, table, "read")
	sleep := nrOf(t, table, "nanosleep")
	futex := nrOf(t, table, "futex")
	sockRead := class(read, bpf.FdClassSocket, 0)
	nap := class(sleep, 0, 0)
	lock := class(futex, 0, 0)

	var b [bpf.OffCPUBuckets]uint64
	b[10] = 3
	r := bpf.OffCPUReading{
		Classes: map[bpf.OffCPUClass]bpf.OffCPUClassStat{
			sockRead: {Count: 3, SumNs: 3_000_000, Bucket: b, LostCount: 1, LostNs: 500},
			nap:      {Count: 2, SumNs: 20_000_000},
			lock:     {Count: 5, SumNs: 7_000},
		},
		Sites: map[bpf.OffCPUSiteKey]bpf.OffCPUSiteStat{
			// Two stacks that reach one call site fold into one site.
			{Class: sockRead, Stack: 4}: {Count: 1, SumNs: 1_000_000},
			{Class: sockRead, Stack: 7}: {Count: 1, SumNs: 1_499_500},
			{Class: nap, Stack: 9}:      {Count: 2, SumNs: 20_000_000},
		},
		Open: []bpf.OffCPUOpen{
			// Open waits count up to the reading in their reason and site.
			{TID: 11, Class: nap, Stack: 9, Ns: 5_000_000},
			// A futex wait has no site: its reason only.
			{TID: 12, Class: lock, Stack: bpf.OffCPUStackNone, Ns: 1_000},
			// One the classifier did not see begin.
			{TID: 13, Class: 0, Stack: bpf.OffCPUStackNone, Ns: 2_000},
		},
	}
	sites := map[int32]lockSite{
		4: {addr: 0x70, frame: symbol.Frame{Func: "main.handle"}},
		7: {addr: 0x70, frame: symbol.Frame{Func: "main.handle"}},
		9: {addr: 0x99, frame: symbol.Frame{Func: "main.nap"}},
	}
	var since [offCPUReasons]uint64
	since[OffCPUPoll] = 40_000_000
	got := foldOffCPU(r, offCPUFold{
		table:       table,
		site:        func(s int32) lockSite { return sites[s] },
		listCap:     8,
		sinceAttach: since,
		threads:     4,
	})

	want := map[OffCPUReason][3]uint64{ // count, sum, since
		OffCPUUnclassified: {0, 2_000, 0},
		OffCPULock:         {5, 8_000, 0},
		OffCPUNet:          {3, 3_000_000, 0},
		OffCPUPoll:         {0, 40_000_000, 40_000_000},
		OffCPUSleep:        {2, 25_000_000, 0},
	}
	if len(got.Reasons) != len(want) {
		t.Fatalf("reasons = %+v, want %d of them", got.Reasons, len(want))
	}
	for _, rs := range got.Reasons {
		w, ok := want[rs.Reason]
		if !ok || rs.Count != w[0] || rs.SumNs != w[1] || rs.SinceAttachNs != w[2] {
			t.Errorf("%s: count %d sum %d since %d, want %v", rs.Reason, rs.Count, rs.SumNs, rs.SinceAttachNs, w)
		}
	}
	for _, rs := range got.Reasons {
		if rs.Reason == OffCPUNet && (len(rs.Buckets) != bpf.OffCPUBuckets || rs.Buckets[10] != 3) {
			t.Errorf("net buckets = %v, want 3 in bucket 10", rs.Buckets)
		}
		if rs.Reason == OffCPUPoll && rs.Buckets != nil {
			t.Errorf("poll has no wait that ended, so no histogram; got %v", rs.Buckets)
		}
	}

	if got.TotalSites != 2 || len(got.Sites) != 2 {
		t.Fatalf("sites = %+v, want 2", got.Sites)
	}
	if s := got.Sites[0]; s.Func != "main.nap" || s.Count != 2 || s.SumNs != 25_000_000 || s.Reason != OffCPUSleep || s.Syscall != "nanosleep" || s.StackID != 9 {
		t.Errorf("top site = %+v, want main.nap: 2 waits, 25ms with the open one", s)
	}
	if s := got.Sites[1]; s.Func != "main.handle" || s.Count != 2 || s.SumNs != 2_499_500 || s.FDClass != "socket" || s.StackID != 7 {
		t.Errorf("second site = %+v, want main.handle folded from two stacks, named by the busier", s)
	}
	if !got.Partial || got.StackLostCount != 1 || got.StackLostNs != 500 {
		t.Errorf("partial %v lost %d/%d, want a lost stack to make the reading partial", got.Partial, got.StackLostCount, got.StackLostNs)
	}
	if got.Threads != 4 {
		t.Errorf("threads = %d, want 4", got.Threads)
	}

	// The cut: one slot, the rest counted as omitted.
	cut := foldOffCPU(r, offCPUFold{table: table, site: func(s int32) lockSite { return sites[s] }, listCap: 1})
	if len(cut.Sites) != 1 || cut.TotalSites != 2 || cut.OmittedCount != 2 || cut.OmittedNs != 2_499_500 {
		t.Errorf("cut to 1: %d sites of %d, omitted %d/%d, want 1 of 2 and the socket site omitted",
			len(cut.Sites), cut.TotalSites, cut.OmittedCount, cut.OmittedNs)
	}

	// No symbolizer: every stack is a site of its own.
	raw := foldOffCPU(r, offCPUFold{table: table, listCap: 8})
	if raw.TotalSites != 3 {
		t.Errorf("unresolved: %d sites, want one per stack (3)", raw.TotalSites)
	}

	// Nothing lost: not partial.
	clean := r
	clean.Classes = map[bpf.OffCPUClass]bpf.OffCPUClassStat{nap: {Count: 2, SumNs: 20_000_000}}
	if f := foldOffCPU(clean, offCPUFold{table: table}); f.Partial {
		t.Errorf("no stack lost and no overflow, but partial")
	}
	// A full site table is partial too.
	full := r
	full.Classes = map[bpf.OffCPUClass]bpf.OffCPUClassStat{nap: {Count: 2, SumNs: 20_000_000, OverflowCount: 1, OverflowNs: 9}}
	if f := foldOffCPU(full, offCPUFold{table: table}); !f.Partial || f.SiteOverflowCount != 1 || f.SiteOverflowNs != 9 {
		t.Errorf("site overflow: partial %v %d/%d, want partial with 1/9", f.Partial, f.SiteOverflowCount, f.SiteOverflowNs)
	}
}

// The waits with no row of their own are divided by their copies as a row is,
// and what no copy accounts for is lost.
func TestFoldOffCPUWaitsWithNoRow(t *testing.T) {
	table := syscallTable("arm64")
	nap := class(nrOf(t, table, "nanosleep"), 0, 0)
	r := bpf.OffCPUReading{
		Classes: map[bpf.OffCPUClass]bpf.OffCPUClassStat{
			nap: {Count: 23, SumNs: 2300, LostCount: 10, LostNs: 1000, OverflowCount: 8, OverflowNs: 800},
		},
		Sites: map[bpf.OffCPUSiteKey]bpf.OffCPUSiteStat{{Class: nap, Stack: 4}: {Count: 5, SumNs: 500}},
		Open:  []bpf.OffCPUOpen{{Class: nap, Stack: bpf.OffCPUStackLost, Ns: 7, Copy: 99}, {Class: nap, Stack: bpf.OffCPUStackLost, Ns: 1}},
	}
	const full = fullStackBase + 1
	shares := newStackShares()
	put := func(stack int32, n int) {
		row := offCPURow(shareRow{scope: uint64(nap), stack: stack}, r)
		shares.add(row, full, uint64(n), 1, [shareMetrics]float64{float64(n), float64(100 * n)})
	}
	put(4, 5)                   // its row is there
	put(77, 8)                  // no row: the overflow
	put(bpf.OffCPUStackLost, 4) // four of the ten with no stack
	got := foldOffCPU(r, offCPUFold{
		table: table,
		site:  func(s int32) lockSite { return lockSite{addr: uint64(s), frame: symbol.Frame{Func: "nap"}} },
		split: func(k bpf.OffCPUSiteKey, s bpf.OffCPUSiteStat) []sharePart {
			return shares.split(shareRow{scope: uint64(k.Class), stack: k.Stack}, [shareMetrics]uint64{s.Count, s.SumNs})
		},
		opened:  func(copy uint64) (int32, bool) { return full, copy == 99 },
		listCap: 8,
	})
	if len(got.Sites) != 1 || got.Sites[0].Count != 17 || got.Sites[0].SumNs != 1707 {
		t.Errorf("sites %+v, want one: 17 waits, 1707ns", got.Sites)
	}
	if got.StackLostCount != 6 || got.StackLostNs != 600 || got.SiteOverflowCount != 0 || !got.Partial {
		t.Errorf("lost %d/%d, overflow %d, partial %v; want 6/600, 0, true", got.StackLostCount, got.StackLostNs, got.SiteOverflowCount, got.Partial)
	}
}
