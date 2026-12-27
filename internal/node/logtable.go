package node

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The kernel's log, classed (#239). It is where the kernel says what no event
// of its own says, in texts that no interface keeps still: each pattern is
// from the source of the versions logKernels names, and says which file. A
// line's text goes no further than this file: a class, and the names a pattern
// captures.

// logKernels is what the patterns were read against.
const logKernels = "Linux 5.10 to 6.18"

// logLine is a record of /dev/kmsg.
type logLine struct {
	seq      uint64
	us       uint64 // on the log's own clock
	facility int    // 0: the kernel's own. A program that writes cannot claim it.
	level    int
	rest     bool // of a line that was cut in two
	text     string
}

// logErr is KERN_ERR. The lower, the worse.
const logErr = 3

// parseLogLine reads "<prefix>,<seq>,<us>,<flags>[,…];<text>\n[ KEY=value\n]…".
func parseLogLine(b string) (l logLine, ok bool) {
	head, text, ok := strings.Cut(b, ";")
	if !ok {
		return l, false
	}
	f := strings.SplitN(head, ",", 4)
	if len(f) < 4 {
		return l, false
	}
	prefix, err1 := strconv.Atoi(f[0])
	seq, err2 := strconv.ParseUint(f[1], 10, 64)
	us, err3 := strconv.ParseUint(f[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return l, false
	}
	text, _, _ = strings.Cut(text, "\n")
	return logLine{seq: seq, us: us, facility: prefix >> 3, level: prefix & 7, rest: strings.HasPrefix(f[3], "c"), text: text}, true
}

// logPattern is one text of the kernel's.
type logPattern struct {
	class pb.NodeHostEventClass // 0: another event has it already, and it counts nowhere
	has   string                // looked for before the pattern is tried
	re    *regexp.Regexp
	fill  func(m []string, e *bpf.NodeLogCount)
	// hook tells the same: with it attached the line counts nowhere.
	hook bpf.NodeHook
	told bool // hook is set
}

const (
	fsReadonly     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_READONLY
	softLockup     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_SOFT_LOCKUP
	hardLockup     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_HARD_LOCKUP
	rcuStall       = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_RCU_STALL
	storageTimeout = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_STORAGE_TIMEOUT
	unclassified   = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_UNCLASSIFIED
)

func device(m []string, e *bpf.NodeLogCount) { e.Device = m[1] }

func filesystem(name string) func([]string, *bpf.NodeLogCount) {
	return func(m []string, e *bpf.NodeLogCount) { e.Device, e.Filesystem = m[1], name }
}

func logCPU(e *bpf.NodeLogCount, s string) {
	if n, err := strconv.ParseUint(s, 10, 31); err == nil {
		e.CPU = int32(n)
	}
}

var logPatterns = []logPattern{
	// block/blk-core.c, blk-mq.c: "I/O error, dev sda, sector 8 op 0x1:(WRITE) flags …"
	{class: blockError, has: " error, dev ", hook: bpf.NodeHookBlockError, told: true,
		re: regexp.MustCompile(`^(?:\w+: )?([\w/ ]+) error, dev (\S+), sector \d+ op 0x[0-9a-f]+:\((\w+)\)`),
		fill: func(m []string, e *bpf.NodeLogCount) {
			e.Device, e.Operation, e.Errno = m[2], logOperation(m[3]), blockErrno(m[1])
		}},
	// fs/ext4/super.c
	{class: fsError, has: "EXT4-fs error (device ", hook: bpf.NodeHookFSError, told: true,
		re: regexp.MustCompile(`^EXT4-fs error \(device ([^)]+)\)`), fill: filesystem("ext4")},
	{class: fsReadonly, has: "Remounting filesystem read-only",
		re: regexp.MustCompile(`^EXT4-fs \(([^)]+)\): Remounting filesystem read-only`), fill: filesystem("ext4")},
	// fs/xfs/xfs_error.c, xfs_buf.c, xfs_fsops.c. It shuts a filesystem down,
	// and remounts none.
	{class: fsError, has: "XFS (",
		re:   regexp.MustCompile(`^XFS \(([^)]+)\): (?:Metadata .* detected at |metadata I/O error in |Corruption of )`),
		fill: filesystem("xfs")},
	// fs/btrfs/messages.c, super.c. Each abort is one line of the first form;
	// the "state" of a filesystem follows its device since 5.18.
	{class: fsError, has: "BTRFS: error (device ",
		re: regexp.MustCompile(`^BTRFS: error \(device ([^ )]+)`), fill: filesystem("btrfs")},
	{class: fsReadonly, has: "forced readonly",
		re: regexp.MustCompile(`^BTRFS info \(device ([^ )]+)[^)]*\): forced readonly`), fill: filesystem("btrfs")},
	// kernel/watchdog.c. The thread's name is anything it called itself.
	{class: softLockup, has: "BUG: soft lockup - CPU#",
		re: regexp.MustCompile(`^(?:watchdog: )?BUG: soft lockup - CPU#(\d+) stuck for \d+s! \[(.*):\d+\]$`),
		fill: func(m []string, e *bpf.NodeLogCount) {
			logCPU(e, m[1])
			e.Thread = m[2]
		}},
	// kernel/watchdog.c, watchdog_hld.c, watchdog_perf.c
	{class: hardLockup, has: "Watchdog detected hard LOCKUP on cpu ",
		re:   regexp.MustCompile(`^(?:(?:NMI )?watchdog: )?(?:CPU\d+: )?Watchdog detected hard LOCKUP on cpu (\d+)`),
		fill: func(m []string, e *bpf.NodeLogCount) { logCPU(e, m[1]) }},
	// kernel/rcu/tree_stall.h, tree_exp.h. The CPUs are on lines of their own.
	{class: rcuStall, has: " stall",
		re: regexp.MustCompile(`^(?:rcu: )?INFO: \S+ (?:self-detected stall on CPU|detected (?:expedited )?stalls? on CPUs/tasks|detected (?:expedited stalls|stall), but suppressed)`)},
	// drivers/nvme/host/pci.c
	{class: storageTimeout, has: "nvme ",
		re: regexp.MustCompile(`^nvme (nvme\d+): I/O (?:tag )?\d+ .*QID \d+ timeout, `), fill: device},
	// drivers/scsi/scsi_lib.c, scsi_logging.c
	{class: storageTimeout, has: "timing out command, waited",
		re: regexp.MustCompile(`\[(\w+)\] (?:tag#\d+ )?timing out command, waited`), fill: device},
	{class: storageTimeout, has: "hostbyte=DID_TIME_OUT",
		re: regexp.MustCompile(`\[(\w+)\] .*hostbyte=DID_TIME_OUT`), fill: device},
	// drivers/ata/libata-eh.c
	{class: storageTimeout, has: " (timeout)",
		re: regexp.MustCompile(`^(ata[\d.]+): cmd .*Emask 0x[0-9a-f]+ \(timeout\)`), fill: device},

	// What other events tell, and the lines that come with it.
	{has: "blocked for more than ", hook: bpf.NodeHookHungTask, told: true, re: regexp.MustCompile(`^INFO: task .* blocked for more than \d+ seconds`)},
	{has: "Blocked by coredump", hook: bpf.NodeHookHungTask, told: true, re: regexp.MustCompile(`^ +Blocked by coredump`)},
	{has: " blocked on ", hook: bpf.NodeHookHungTask, told: true, re: regexp.MustCompile(`^INFO: task .* (?:is |<writer> |<reader> )*blocked on an? `)},
	{has: "/proc/sys/kernel/hung_task_timeout_secs", hook: bpf.NodeHookHungTask, told: true, re: regexp.MustCompile(`^"echo 0 > `)},
	{has: "ainted", hook: bpf.NodeHookHungTask, told: true, re: regexp.MustCompile(`^ +(?:Not tainted|Tainted: )`)},
	{has: "ut of memory: Killed process ", hook: bpf.NodeHookOOM, told: true, re: regexp.MustCompile(`^(?:Memory cgroup out|Out) of memory: Killed process `)},
	{has: "mce: ", hook: bpf.NodeHookMachineCheck, told: true, re: regexp.MustCompile(`^mce: `)},
}

// classLog reads a line of the log. attached says which hooks are on, and tell
// the same themselves. counts is false for a line that counts nowhere: one a
// program wrote, one another event has, and one below an error that no pattern
// knows.
func classLog(l logLine, attached func(bpf.NodeHook) bool) (e bpf.NodeLogCount, counts bool) {
	e.CPU = -1
	if l.facility != 0 || l.rest {
		return e, false
	}
	for _, p := range logPatterns {
		if !strings.Contains(l.text, p.has) {
			continue
		}
		m := p.re.FindStringSubmatch(l.text)
		if m == nil {
			continue
		}
		if p.told && attached(p.hook) {
			return e, false
		}
		if p.class == 0 {
			break // nothing tells it: it is an error like any other
		}
		e.Class = int32(p.class)
		if p.fill != nil {
			p.fill(m, &e)
		}
		return e, true
	}
	e.Class = int32(unclassified)
	return e, l.level <= logErr
}

// logOperation is blockOperation, by the kernel's name for it (blk_op_name).
func logOperation(name string) string {
	switch name {
	case "READ", "WRITE", "DISCARD", "FLUSH":
		return strings.ToLower(name)
	case "SECURE_ERASE":
		return "discard" // as blktrace has it
	}
	return "other"
}

// blockErrno is the errno the kernel gives for the name of a block status
// (blk_errors in block/blk-core.c). "" for one it did not have by logKernels.
func blockErrno(status string) string {
	return map[string]string{
		"operation not supported": "EOPNOTSUPP", "timeout": "ETIMEDOUT", "critical space allocation": "ENOSPC",
		"recoverable transport": "ENOLINK", "critical target": "EREMOTEIO", "critical nexus": "EBADE",
		"reservation conflict": "EBADE", "critical medium": "ENODATA", "protection": "EILSEQ",
		"kernel resource": "ENOMEM", "device resource": "EBUSY", "nonblocking retry": "EAGAIN",
		"device offline": "ENODEV", "duration limit exceeded": "ETIME", "invalid": "EINVAL", "I/O": "EIO",
	}[status]
}

// logTells reports whether a pattern is of the class.
func logTells(c pb.NodeHostEventClass) bool {
	return c == unclassified || slices.ContainsFunc(logPatterns, func(p logPattern) bool { return p.class == c })
}
