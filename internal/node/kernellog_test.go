package node

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fakeLog is a kernel's log, on a clock an hour ahead of the machine's.
type fakeLog struct {
	mu    sync.Mutex
	seq   uint64
	lines []string
	over  bool // the reader's place was overwritten
}

const logAhead = time.Hour

func (l *fakeLog) open() (logFile, error) { return l, nil }
func (l *fakeLog) Close() error           { return nil }

func (l *fakeLog) Read(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.over {
		l.over = false
		return 0, syscall.EPIPE
	}
	if len(l.lines) == 0 {
		return 0, syscall.EAGAIN
	}
	n := copy(b, l.lines[0])
	l.lines = l.lines[1:]
	return n, nil
}

func (l *fakeLog) say(prefix int, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	us := (sinceBoot() + logAhead) / time.Microsecond
	l.lines = append(l.lines, fmt.Sprintf("%d,%d,%d,-,caller=T1;%s\n SUBSYSTEM=block\n DEVICE=b8:0\n", prefix, l.seq, us, text))
	l.seq++
}

func (l *fakeLog) overwrite(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq += uint64(n)
	l.over = true
}

func none(bpf.NodeHook) bool  { return false }
func every(bpf.NodeHook) bool { return true }

// Each text is the kernel's, as the versions print it.
func TestLogLinesAreClassed(t *testing.T) {
	for _, c := range []struct {
		level int
		text  string
		want  bpf.NodeLogCount
	}{
		{3, "blk_update_request: I/O error, dev sda, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0", bpf.NodeLogCount{Class: int32(blockError), Device: "sda", Operation: "write", Errno: "EIO"}},
		{3, "critical medium error, dev nvme0n1, sector 8 op 0x0:(READ) flags 0x80700 phys_seg 4 prio class 2", bpf.NodeLogCount{Class: int32(blockError), Device: "nvme0n1", Operation: "read", Errno: "ENODATA"}},
		{2, "EXT4-fs error (device sda1): ext4_lookup:1855: inode #2: comm ls: iget: checksum invalid", bpf.NodeLogCount{Class: int32(fsError), Device: "sda1", Filesystem: "ext4"}},
		{2, "EXT4-fs (sda1): Remounting filesystem read-only", bpf.NodeLogCount{Class: int32(fsReadonly), Device: "sda1", Filesystem: "ext4"}},
		{1, "XFS (dm-3): Metadata CRC error detected at xfs_agf_read_verify+0xd0/0xf0 [xfs], xfs_agf block 0x1", bpf.NodeLogCount{Class: int32(fsError), Device: "dm-3", Filesystem: "xfs"}},
		{1, `XFS (sdb1): metadata I/O error in "xfs_da_read_buf+0xd9/0x130" at daddr 0x3b len 8 error 5`, bpf.NodeLogCount{Class: int32(fsError), Device: "sdb1", Filesystem: "xfs"}},
		{1, "XFS (sdb1): Corruption of in-memory data detected.  Shutting down filesystem", bpf.NodeLogCount{Class: int32(fsError), Device: "sdb1", Filesystem: "xfs"}},
		{2, "BTRFS: error (device sdc) in btrfs_commit_transaction:2377: errno=-5 IO failure (Error while writing out transaction)", bpf.NodeLogCount{Class: int32(fsError), Device: "sdc", Filesystem: "btrfs"}},
		{2, "BTRFS: error (device sdc state A) in btrfs_run_delayed_refs:2149: errno=-28 No space left", bpf.NodeLogCount{Class: int32(fsError), Device: "sdc", Filesystem: "btrfs"}},
		{6, "BTRFS info (device sdc state EA): forced readonly", bpf.NodeLogCount{Class: int32(fsReadonly), Device: "sdc", Filesystem: "btrfs"}},
		{0, "watchdog: BUG: soft lockup - CPU#3 stuck for 22s! [kworker/3:1:4242]", bpf.NodeLogCount{Class: int32(softLockup), CPU: 3, Thread: "kworker/3:1"}},
		{0, "NMI watchdog: Watchdog detected hard LOCKUP on cpu 7", bpf.NodeLogCount{Class: int32(hardLockup), CPU: 7}},
		{0, "watchdog: CPU2: Watchdog detected hard LOCKUP on cpu 5", bpf.NodeLogCount{Class: int32(hardLockup), CPU: 5}},
		{3, "rcu: INFO: rcu_sched self-detected stall on CPU", bpf.NodeLogCount{Class: int32(rcuStall)}},
		{3, "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:", bpf.NodeLogCount{Class: int32(rcuStall)}},
		{3, "rcu: INFO: rcu_preempt detected expedited stalls on CPUs/tasks: { 3-... } 21 jiffies s: 9 root: 0x8/.", bpf.NodeLogCount{Class: int32(rcuStall)}},
		{4, "nvme nvme0: I/O 26 QID 4 timeout, aborting", bpf.NodeLogCount{Class: int32(storageTimeout), Device: "nvme0"}},
		{4, "nvme nvme0: I/O tag 26 (101a) opcode 0x1 (I/O Cmd) QID 4 timeout, aborting req_op:WRITE(1) size:4096", bpf.NodeLogCount{Class: int32(storageTimeout), Device: "nvme0"}},
		{6, "sd 0:0:0:0: [sda] tag#5 FAILED Result: hostbyte=DID_TIME_OUT driverbyte=DRIVER_OK cmd_age=30s", bpf.NodeLogCount{Class: int32(storageTimeout), Device: "sda"}},
		{3, "sd 0:0:0:0: [sda] tag#5 timing out command, waited 180s", bpf.NodeLogCount{Class: int32(storageTimeout), Device: "sda"}},
		{3, "ata1.00: cmd 60/08:00:00:00:00/00:00:00:00:00/40 tag 0 ncq dma 4096 in\\x0a         res 40/00:00:00:00:00/00:00:00:00:00/00 Emask 0x4 (timeout)", bpf.NodeLogCount{Class: int32(storageTimeout), Device: "ata1.00"}},
		{3, "EXT4-fs (loop0): VFS: Can't find ext4 filesystem", bpf.NodeLogCount{Class: int32(unclassified)}},
		// Told by an event, where it is attached.
		{3, "INFO: task mkdir:311 blocked for more than 120 seconds.", bpf.NodeLogCount{Class: int32(unclassified)}},
	} {
		if c.want.CPU == 0 && c.want.Class != int32(softLockup) && c.want.Class != int32(hardLockup) {
			c.want.CPU = -1
		}
		got, counts := classLog(logLine{level: c.level, text: c.text}, none)
		if !counts || got != c.want {
			t.Errorf("%q:\n got %+v, %v\nwant %+v", c.text, got, counts, c.want)
		}
		if _, counts := classLog(logLine{facility: 1, level: c.level, text: c.text}, none); counts {
			t.Errorf("a program's line counted: %q", c.text)
		}
	}
	for text, level := range map[string]int{
		"I/O error, dev sda, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0":   3,
		"EXT4-fs error (device sda1): ext4_lookup:1855: inode #2: comm ls: iget":               2,
		"INFO: task mkdir:311 blocked for more than 120 seconds.":                              3,
		"INFO: task a:1 is blocked on a mutex likely owned by task b:2.":                       3,
		"INFO: task a:1 <writer> blocked on an rw-semaphore likely owned by task b:2 <reader>": 3,
		"      Not tainted 6.18.0 #1":                                                          3,
		"Memory cgroup out of memory: Killed process 12 (exe) total-vm:1kB":                    3,
		"EXT4-fs (sda1): mounted filesystem with ordered data mode":                            6,
	} {
		if got, counts := classLog(logLine{level: level, text: text}, every); counts {
			t.Errorf("counted twice, or no error: %q as %+v", text, got)
		}
	}
	if _, counts := classLog(logLine{level: 3, rest: true, text: "the end of a line"}, none); counts {
		t.Error("a line cut in two counts twice")
	}
}

func TestALogLineIsRead(t *testing.T) {
	l, ok := parseLogLine("11,4021,98000123,c,caller=C2;a;b, c\n SUBSYSTEM=scsi\n")
	if want := (logLine{seq: 4021, us: 98000123, facility: 1, level: 3, rest: true, text: "a;b, c"}); !ok || l != want {
		t.Errorf("%+v, %v", l, ok)
	}
	for _, bad := range []string{"", "no header", "1,2;x", "a,b,c,d;x"} {
		if _, ok := parseLogLine(bad); ok {
			t.Errorf("read %q", bad)
		}
	}
}

// The log's lines are in the answers by class, and their text is in none.
func TestTheKernelsLogIsCounted(t *testing.T) {
	log := &fakeLog{}
	r, f := testRecorder(t, Options{setting: hungOn, openLog: log.open})
	f.mu.Lock()
	f.missing = map[bpf.NodeHook]string{bpf.NodeHookBlockError: "no such file"}
	f.mu.Unlock()
	began := time.Now()
	const secret = "s3cr3t"
	log.say(2, "EXT4-fs (sda1): Remounting filesystem read-only")
	for range 3 {
		log.say(3, "something no pattern knows, with a "+secret)
	}
	log.say(8|3, "a program's error, with a "+secret)
	log.say(3, "I/O error, dev sda, sector 2048 op 0x1:(WRITE) flags 0x800 "+secret)
	log.say(0, "watchdog: BUG: soft lockup - CPU#0 stuck for 22s! [a:b:12]")

	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began)})
	for c, want := range map[pb.NodeHostEventClass]string{
		fsReadonly: "1", unclassified: "3", softLockup: "1", hardLockup: "0", rcuStall: "0", storageTimeout: "0",
		blockError: "UNSUPPORTED_KERNEL >=1", fsError: "0",
	} {
		if got := sayHost(hostEvents(t, s, c)); got != want {
			t.Errorf("%v: %s, want %s", c, got, want)
		}
	}
	if e := hostEvents(t, s, softLockup).Rows[0].Event; e.Cpu == nil || *e.Cpu != 0 || e.Thread != "a:b" {
		t.Errorf("a soft lockup: %v", e)
	}
	if e := hostEvents(t, s, unclassified).Rows; len(e) != 1 || e[0].Event.Cpu != nil {
		t.Errorf("unclassified lines: %v", e)
	}
	if at := hostEvents(t, s, fsReadonly).First.AsTime(); at.Before(began) || at.After(time.Now()) {
		t.Errorf("a line's time is %v, want about %v", at, began)
	}
	h, evs := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}})
	if len(evs) != 4 || !h.Complete {
		t.Errorf("a dump: %d, complete %v", len(evs), h.Complete)
	}
	for _, m := range append([]proto.Message{s, h}, func() (out []proto.Message) {
		for _, e := range evs {
			out = append(out, e)
		}
		return out
	}()...) {
		if b, _ := protojson.Marshal(m); strings.Contains(string(b), secret) || strings.Contains(string(b), "no pattern knows, ") {
			t.Errorf("a line's text is in %s", b)
		}
	}
}

// Lines the kernel overwrote, or that are still to be read, leave the classes
// of the log without a number, and no other.
func TestLogLinesNotReadAreALoss(t *testing.T) {
	log := &fakeLog{}
	r, _ := testRecorder(t, Options{setting: hungOn, openLog: log.open})
	began := time.Now()
	log.say(3, "one")
	summarize(t, r, &pb.SummarizeRequest{})
	log.overwrite(50)
	log.say(3, "two")
	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began)})
	for c, want := range map[pb.NodeHostEventClass]string{
		unclassified: "LOST >=2", softLockup: "LOST >=0", fsError: "LOST >=0", blockError: "0", machineCheck: "0",
	} {
		if got := sayHost(hostEvents(t, s, c)); got != want {
			t.Errorf("%v: %s, want %s", c, got, want)
		}
	}
	h, _ := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}})
	if h.Complete || len(h.Losses) != 1 || h.Losses[0].Records != 50 || h.Losses[0].HostClass != 0 {
		t.Errorf("complete %v, losses %v", h.Complete, h.Losses)
	}

	storm := &fakeLog{}
	r, _ = testRecorder(t, Options{setting: hungOn, openLog: storm.open})
	began = time.Now()
	for range logFlush * 2 {
		storm.say(3, "again")
	}
	if got := sayHost(hostEvents(t, summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began)}), unclassified)); !strings.HasPrefix(got, "LOST >=") {
		t.Errorf("with lines still to be read: %s", got)
	}
}

func TestALogThatCannotBeReadIsNoZero(t *testing.T) {
	r, _ := testRecorder(t, Options{setting: hungOn, openLog: func() (logFile, error) { return nil, syscall.EPERM }})
	began := time.Now()
	s := summarize(t, r, &pb.SummarizeRequest{From: timestamppb.New(began)})
	for c, want := range map[pb.NodeHostEventClass]string{unclassified: "UNSUPPORTED_KERNEL", fsReadonly: "UNSUPPORTED_KERNEL", fsError: "0"} {
		if got := sayHost(hostEvents(t, s, c)); got != want {
			t.Errorf("%v: %s, want %s", c, got, want)
		}
	}
	h, _ := dump(t, r, &pb.DumpRequest{From: timestamppb.New(began), Kinds: []pb.NodeEventKind{nodeEvent}})
	if h.Complete || h.Probe.State != pb.ProbeState_PROBE_STATE_PARTIAL || !strings.Contains(h.Probe.Detail, "/dev/kmsg") {
		t.Errorf("complete %v, probe %v", h.Complete, h.Probe)
	}
}

// A line is never timed before it was written, which would put it outside the
// window of who asks from then on, however NTP bends the machine's clock and
// however late the line is read. The log's clock stops in a suspend.
func TestALogLinesTime(t *testing.T) {
	log := &fakeLog{}
	l := newLogLane(time.Hour, log.open, func() map[bpf.NodeHook]string { return nil })
	raw, ahead, skew := 100*time.Second, 7*time.Second, 0.0
	l.raw = func() time.Duration { return raw }
	l.boot = func() time.Duration { return raw + ahead + time.Duration(float64(raw-100*time.Second)*skew) }
	if why := l.start(); why != "" {
		t.Fatal(why)
	}
	for _, ppm := range []float64{0, 500, -500, 80_000} { // the last is chrony's fastest
		skew = ppm / 1e6
		raw = 100 * time.Second
		l.stop()
		l.start()
		for i := range 2000 {
			raw += time.Duration(i%7) * time.Millisecond
			if i == 1000 {
				ahead += time.Minute // suspended
				l.read(1)
			}
			wrote := l.boot()
			log.lines = append(log.lines, fmt.Sprintf("3,%d,%d,-;an error", i, (raw-90*time.Second)/time.Microsecond))
			raw += time.Duration(i%5) * time.Millisecond // read late
			l.read(1)
			if i%3 == 0 {
				l.read(1) // and found empty
			}
			_, open := l.aggregates(0)
			if len(open) != 1 {
				t.Fatalf("%d counts", len(open))
			}
			if at := open[0].Last; at < wrote || at > l.boot() {
				t.Fatalf("%v ppm, line %d: written at %v, told at %v, read at %v", ppm, i, wrote, at, l.boot())
			}
			clear(l.rows)
		}
	}
}

// A filesystem that becomes read-only is told by the log, the mount table or
// both, once; one that was mounted so is not.
func TestReadonlyFilesystemsAreToldOnce(t *testing.T) {
	const before = `21 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro
22 21 0:5 / /proc rw - proc proc rw
23 21 8:16 / /data rw - f2fs /dev/sdb rw
24 21 8:16 /x /bind ro - f2fs /dev/sdb rw
25 21 8:32 / /cd ro - ext4 /dev/sdc ro
26 21 8:48 / /re rw - vfat /dev/sdd rw
`
	text := before
	m := mountTable{read: func() ([]byte, error) { return []byte(text), nil }}
	if gone := m.refresh(); gone != nil {
		t.Fatalf("at first: %v", gone)
	}
	text = strings.NewReplacer("sda1 rw", "sda1 ro", "sdb rw", "sdb ro", "26 21 8:48 / /re rw", "31 21 8:48 / /re ro", "sdd rw", "sdd ro").Replace(before)
	gone := m.refresh()
	if len(gone) != 2 || gone[0].device != "8:1" || gone[1].device != "8:16" || gone[1].fs != "f2fs" {
		t.Fatalf("read-only: %v", gone)
	}
	if again := m.refresh(); again != nil {
		t.Errorf("told again: %v", again)
	}

	log := &fakeLog{}
	l := newLogLane(time.Hour, log.open, func() map[bpf.NodeHook]string { return nil })
	l.start()
	log.say(2, "EXT4-fs (sda1): Remounting filesystem read-only")
	l.readonly(gone, func(id string) string { return map[string]string{"8:1": "sda1", "8:16": "sdb"}[id] })
	log.say(2, "EXT4-fs (sdb): Remounting filesystem read-only") // the log a moment later
	l.read(logBatch)
	_, open := l.aggregates(0)
	if len(open) != 2 || open[0].Count != 1 || open[1].Count != 1 {
		t.Errorf("counted: %+v", open)
	}
}

func BenchmarkClassLog(b *testing.B) {
	for name, text := range map[string]string{
		"no pattern": "usb 1-1: device descriptor read/64, error -71 and some more of a line that says it at length",
		"a disk's":   "I/O error, dev sda, sector 2048 op 0x1:(WRITE) flags 0x800 phys_seg 1 prio class 0",
	} {
		raw := "3,4021,98000123,-;" + text + "\n"
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				l, _ := parseLogLine(raw)
				classLog(l, none)
			}
		})
	}
}
