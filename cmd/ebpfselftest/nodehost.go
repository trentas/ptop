//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodehost: the machine's own trouble (#239) ─────────────────────────────
//
// Two loop devices of the case's own. The file under one has no room, and each
// write to it is an error the disk returns. The other has an ext4 that is told
// to find errors in itself, and is then frozen under a container's process,
// which hangs. The kernel's hung-task detector is set to a second meanwhile,
// and set back.

const (
	hostBlockErrors = 7
	hostFSErrors    = 4
	hostHungFor     = 4500 * time.Millisecond
	hostWakes       = 100 * time.Millisecond

	hungTimeout  = "hung_task_timeout_secs"
	hungInterval = "hung_task_check_interval_secs"
	hungWarnings = "hung_task_warnings"
	hungPanic    = "hung_task_panic"
	freezeFS     = 0xC0045877 // FIFREEZE, uapi/linux/fs.h
	thawFS       = 0xC0045878

	hungFound = "hung_task_detect_count" // since the boot; not on every kernel
)

func sysctl(name string) (int, error) {
	b, err := os.ReadFile("/proc/sys/kernel/" + name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

func setSysctl(name string, v int) error {
	return os.WriteFile("/proc/sys/kernel/"+name, []byte(strconv.Itoa(v)), 0)
}

// loopOver attaches a loop device to a file. It goes once nothing has it open.
func loopOver(path string) (*os.File, error) {
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer ctl.Close()
	under, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer under.Close()
	for range 20 {
		n, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
		if err != nil {
			return nil, fmt.Errorf("a free loop device: %w", err)
		}
		dev, err := os.OpenFile(fmt.Sprintf("/dev/loop%d", n), os.O_RDWR|unix.O_DIRECT, 0)
		if err != nil {
			return nil, err
		}
		err = unix.IoctlLoopConfigure(int(dev.Fd()), &unix.LoopConfig{
			Fd: uint32(under.Fd()), Size: 4096, Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_AUTOCLEAR},
		})
		if err == nil {
			return dev, nil
		}
		_ = dev.Close()
		if !errors.Is(err, unix.EBUSY) { // another took it first
			return nil, fmt.Errorf("configure loop%d: %w", n, err)
		}
	}
	return nil, errors.New("every free loop device was taken by another")
}

// alignedBlock is a buffer O_DIRECT takes.
func alignedBlock() []byte {
	b := make([]byte, 8192)
	off := int(4096 - uintptr(unsafe.Pointer(&b[0]))%4096)
	return b[off : off+4096]
}

func hostCount(s *pb.SummarizeResponse, c pb.NodeHostEventClass) *pb.NodeHostEventCount {
	for _, n := range s.GetHostEvents() {
		if n.Class == c {
			return n
		}
	}
	return &pb.NodeHostEventCount{Detail: "no such class in the summary"}
}

func hostSay(n *pb.NodeHostEventCount) string {
	s := strings.TrimPrefix(n.Absence.String(), "NODE_COUNT_ABSENCE_")
	if n.Count != nil {
		s = strconv.FormatUint(*n.Count, 10)
	}
	if n.AtLeast != nil {
		s += fmt.Sprintf(" at least %d", *n.AtLeast)
	}
	if n.AtMost != nil {
		s += fmt.Sprintf(" at most %d", *n.AtMost)
	}
	for _, r := range n.Rows {
		s += fmt.Sprintf(", %d of [%v]", r.Count, r.Event)
	}
	if n.Count == nil || n.Detail != "" {
		s += " (" + n.Detail + ")"
	}
	return s
}

func checkNodeHost(g *grader, _ int) {
	const axis = "nodehost"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	const (
		blockErr = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_BLOCK_IO_ERROR
		fsErr    = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_ERROR
		hung     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_HUNG_TASK
		mce      = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_MACHINE_CHECK
	)
	dir, err := os.MkdirTemp("", "ptop-selftest-nodehost-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.Remove(dir)
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=80m"); err != nil {
		broken("a tmpfs", err)
		return
	}
	defer unix.Unmount(dir, unix.MNT_DETACH)

	// The disk with no room under it.
	full := filepath.Join(dir, "full")
	if err := errors.Join(os.Mkdir(full, 0o700), unix.Mount("tmpfs", full, "tmpfs", 0, "size=1m")); err != nil {
		broken("a tmpfs that fills", err)
		return
	}
	defer unix.Unmount(full, unix.MNT_DETACH)
	badImage := filepath.Join(full, "disk")
	if err := errors.Join(os.WriteFile(badImage, nil, 0o600), os.Truncate(badImage, 16<<20)); err != nil {
		broken("the disk with no room", err)
		return
	}
	if err := os.WriteFile(filepath.Join(full, "fill"), make([]byte, 2<<20), 0o600); !errors.Is(err, unix.ENOSPC) {
		broken("fill the tmpfs", fmt.Errorf("want no space left, got %v", err))
		return
	}
	bad, err := loopOver(badImage)
	if err != nil {
		broken("the disk with no room", err)
		return
	}
	defer bad.Close()

	// The one with an ext4. Its blocks are no smaller than the loop device's: the
	// default of a small disk is 1024 in some mke2fs.conf, which does not mount.
	image := filepath.Join(dir, "ext4")
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, 32<<20)); err != nil {
		broken("the ext4's disk", err)
		return
	}
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-b", "4096", image).CombinedOutput(); err != nil {
		broken("mkfs.ext4", fmt.Errorf("%w: %s", err, out))
		return
	}
	good, err := loopOver(image)
	if err != nil {
		broken("the ext4's disk", err)
		return
	}
	mnt := filepath.Join(dir, "mnt")
	err = errors.Join(os.Mkdir(mnt, 0o700), unix.Mount(good.Name(), mnt, "ext4", 0, "errors=continue"))
	_ = good.Close() // the mount has it
	if err != nil {
		broken("mount the ext4", err)
		return
	}
	defer unix.Unmount(mnt, unix.MNT_DETACH)

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	summary := func(from, to time.Time) *pb.SummarizeResponse {
		s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to)})
		if err != nil {
			broken("a summary", err)
		}
		return s
	}
	rowsOf := func(n *pb.NodeHostEventCount, dev string) (rows []*pb.NodeHostEventRow) {
		for _, r := range n.GetRows() {
			if r.Event.Device == dev {
				rows = append(rows, r)
			}
		}
		return rows
	}

	// Disks and filesystems.
	from := time.Now()
	badName, goodName := filepath.Base(bad.Name()), filepath.Base(good.Name())
	block := alignedBlock()
	told := map[string]uint64{} // what the writer was
	for i := range hostBlockErrors {
		_, err := unix.Pwrite(int(bad.Fd()), block, int64(i)*64<<10)
		var no syscall.Errno
		if !errors.As(err, &no) {
			broken("a write the disk refuses", fmt.Errorf("it returned %v", err))
			return
		}
		told[unix.ErrnoName(no)]++
	}
	for i := range 5 { // and what the disk does not refuse
		if _, err := unix.Pread(int(bad.Fd()), block, int64(i)*64<<10); err != nil {
			broken("a read of the disk with no room", err)
			return
		}
	}
	for range hostFSErrors {
		if err := os.WriteFile("/sys/fs/ext4/"+goodName+"/trigger_fs_error", []byte("ptop selftest"), 0); err != nil {
			broken("an error in the ext4", err)
			return
		}
	}
	s := summary(from, time.Now())
	if s == nil {
		return
	}
	disks := hostCount(s, blockErr)
	rows := rowsOf(disks, badName)
	ok := disks.Count != nil && len(rows) == len(told)
	for _, r := range rows {
		ok = ok && r.Event.Operation == "write" && told[r.Event.Errno] == r.Count && r.Owner == nil
	}
	g.check(axis, "each write a disk refused is an error of that disk, with the errno its writer was given", ok,
		fmt.Sprintf("%d writes of %s, by errno %v", hostBlockErrors, badName, told), hostSay(disks))
	g.check(axis, "the other disk has none", disks.Count != nil && len(rowsOf(disks, goodName)) == 0, "no row of "+goodName, hostSay(disks))
	fss := hostCount(s, fsErr)
	rows = rowsOf(fss, goodName)
	g.check(axis, "an error ext4 found in a filesystem is that device's", fss.Count != nil && len(rows) == 1 &&
		rows[0].Count == hostFSErrors && rows[0].Event.Filesystem == "ext4",
		fmt.Sprintf("%d of %s", hostFSErrors, goodName), hostSay(fss))
	mces := hostCount(s, mce)
	if runtime.GOARCH == "amd64" {
		g.check(axis, "machine checks are watched", mces.Count != nil, "a number", hostSay(mces))
	} else {
		g.check(axis, "machine checks are x86's", mces.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL,
			"UNSUPPORTED_KERNEL", hostSay(mces))
	}
	_, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_NODE_EVENT}})
	if err != nil {
		broken("dump the machine's events", err)
		return
	}
	dumped := uint64(0)
	for _, e := range events {
		if h := e.GetHostEvent(); h.GetDevice() == badName || h.GetDevice() == goodName {
			dumped += e.GetCounted().GetCount()
		}
	}
	g.check(axis, "a dump has the same ones", dumped == hostBlockErrors+hostFSErrors, strconv.Itoa(hostBlockErrors+hostFSErrors), fmt.Sprint(dumped))

	checkNodeHung(g, axis, mnt, summary, func(s *pb.SummarizeResponse) *pb.NodeHostEventCount { return hostCount(s, hung) })
	checkNodeLinks(g, axis, rec, summary, rowsOf)
	// Last: it leaves the ext4 read-only.
	checkNodeLog(g, axis, badName, goodName, mnt, rec, summary, rowsOf)
}

// checkNodeLinks takes an interface down and up, and a pair between the machine
// and a pod, with a trigger waiting for the first.
func checkNodeLinks(g *grader, axis string, rec *node.Recorder,
	summary func(from, to time.Time) *pb.SummarizeResponse, rowsOf func(*pb.NodeHostEventCount, string) []*pb.NodeHostEventRow) {
	const (
		down   = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_DOWN
		up     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_LINK_UP
		dev    = "ptopst0"
		pair   = "ptopst1"
		rounds = 3
	)
	ip := func(args ...string) bool {
		if out, err := exec.Command("ip", append([]string{"link"}, args...)...).CombinedOutput(); err != nil {
			g.broken(axis, "ip link "+strings.Join(args, " "), fmt.Errorf("%w: %s", err, out))
			return false
		}
		return true
	}
	defer exec.Command("ip", "link", "del", dev).Run()
	defer exec.Command("ip", "link", "del", pair).Run()
	if !ip("add", dev, "type", "dummy") || !ip("add", pair, "type", "veth", "peer", "name", pair+"p") ||
		!ip("set", dev, "up") || !ip("set", pair, "up") || !ip("set", pair+"p", "up") {
		return
	}
	time.Sleep(300 * time.Millisecond) // they were read
	id, err := rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
		Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_NODE_EVENT, Scope: &pb.NodeTrigger_Node{Node: true}, HostClass: down,
		TtlSeconds: 60, MaxFires: 1, PostSeconds: proto.Uint32(1),
	}})
	if err != nil {
		g.broken(axis, "arm a trigger on the node", err)
		return
	}
	defer rec.Disarm(id)
	from := time.Now()
	for range rounds {
		if !ip("set", dev, "down") || !ip("set", dev, "up") {
			return
		}
	}
	if !ip("set", pair, "down") {
		return
	}
	time.Sleep(hostWakes) // the recorder has
	s := summary(from, time.Now())
	if s == nil {
		return
	}
	downs, ups := hostCount(s, down), hostCount(s, up)
	d, u := rowsOf(downs, dev), rowsOf(ups, dev)
	g.check(axis, "an interface taken down and up is told each time", downs.Count != nil && ups.Count != nil &&
		len(d) == 1 && d[0].Count == rounds && d[0].Event.GetTakenDown() && len(u) == 1 && u[0].Count == rounds,
		fmt.Sprintf("%d down, by hand, and %d up of %s", rounds, rounds, dev), hostSay(downs)+"; up "+hostSay(ups))
	g.check(axis, "an interface between the machine and a pod is not", len(rowsOf(downs, pair)) == 0 && len(rowsOf(downs, pair+"p")) == 0,
		"none of "+pair, hostSay(downs))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var fired *pb.NodeTriggerFire
	_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
		if f.TriggerId == id && f.Ready {
			fired = f
			cancel()
		}
		return nil
	})
	g.check(axis, "a trigger on the node fires on it, and keeps the window", fired.GetEvent().GetHostEvent().GetDevice() == dev && fired.GetWindow() != nil,
		"a fire on "+dev, fmt.Sprintf("%v, window %v", fired.GetEvent(), fired.GetWindow() != nil))
}

// checkNodeLog has the kernel write to its log: an ext4 that remounts itself
// read-only, and disks with no ext4 on them, each an error no pattern knows.
// Then a program writes the same words.
func checkNodeLog(g *grader, axis, badName, goodName, mnt string, rec *node.Recorder,
	summary func(from, to time.Time) *pb.SummarizeResponse, rowsOf func(*pb.NodeHostEventCount, string) []*pb.NodeHostEventRow) {
	const (
		readonly     = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_READONLY
		unclassified = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_UNCLASSIFIED
		fsErr        = pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_FS_ERROR
		notExt4      = 3
		secret       = "ptop-selftest-secret"
	)
	broken := func(what string, err error) { g.broken(axis, what, err) }
	// now is a time by which the recorder has woken for what was planted.
	now := func() time.Time { time.Sleep(hostWakes); return time.Now() }
	log, err := os.OpenFile("/dev/kmsg", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		broken("the kernel's log", err)
		return
	}
	defer log.Close()

	summary(time.Now(), time.Now()) // what came before is read
	from := time.Now()
	if err := unix.Mount("", mnt, "", unix.MS_REMOUNT, "errors=remount-ro"); err != nil {
		broken("remount the ext4", err)
		return
	}
	if err := os.WriteFile("/sys/fs/ext4/"+goodName+"/trigger_fs_error", []byte(secret), 0); err != nil {
		broken("an error in the ext4", err)
		return
	}
	if _, err := log.WriteString("<3>EXT4-fs (sdz9): Remounting filesystem read-only " + secret); err != nil {
		broken("write to the kernel's log", err)
		return
	}
	s := summary(from, now())
	if s == nil {
		return
	}
	n := hostCount(s, readonly)
	rows := rowsOf(n, goodName)
	g.check(axis, "a filesystem that remounts itself read-only is told once", n.Count != nil && len(rows) == 1 && rows[0].Count == 1 &&
		rows[0].Event.Filesystem == "ext4" && len(rowsOf(n, "sdz9")) == 0, "1 of "+goodName+", and none of sdz9", hostSay(n))
	n = hostCount(s, fsErr)
	rows = rowsOf(n, goodName)
	g.check(axis, "its error is not counted again from the log", len(rows) == 1 && rows[0].Count == 1, "1 of "+goodName, hostSay(n))

	time.Sleep(failEvery) // ext4 said more, which no pattern knows: counts are by interval
	summary(time.Now(), time.Now())
	disks := time.Now()
	for range notExt4 {
		if err := unix.Mount("/dev/"+badName, mnt, "ext4", 0, ""); err == nil {
			_ = unix.Unmount(mnt, unix.MNT_DETACH)
			broken("a mount of a disk with no ext4", errors.New("it was mounted"))
			return
		}
	}
	if _, err := log.WriteString("<3>an error, " + secret); err != nil {
		broken("write to the kernel's log", err)
		return
	}
	if s = summary(disks, now()); s == nil {
		return
	}
	n = hostCount(s, unclassified)
	g.check(axis, "an error of the kernel's that no pattern knows is counted, and a program's is not", n.Count != nil && *n.Count == notExt4,
		strconv.Itoa(notExt4), hostSay(n))
	h, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_NODE_EVENT}})
	if err != nil {
		broken("dump the machine's events", err)
		return
	}
	told := fmt.Sprint(s, h, events)
	g.check(axis, "no line's text is in any answer", !strings.Contains(told, secret), "none", fmt.Sprintf("%d bytes of answers, with it: %v", len(told), strings.Contains(told, secret)))
}

// checkNodeHung freezes a filesystem under a container's process, with the
// detector at a second, and then turns the detector off.
func checkNodeHung(g *grader, axis, mnt string, summary func(from, to time.Time) *pb.SummarizeResponse,
	count func(*pb.SummarizeResponse) *pb.NodeHostEventCount) {
	broken := func(what string, err error) { g.broken(axis, what, err) }
	const plants = "a hung task is its container's"
	timeout, err := sysctl(hungTimeout)
	if err != nil {
		g.skip(axis, plants, "this kernel was built without its hung-task detector")
		return
	}
	if p, err := sysctl(hungPanic); err != nil || p != 0 {
		g.skip(axis, plants, "kernel.hung_task_panic is set: a hung task would take this machine down")
		return
	}
	interval, err1 := sysctl(hungInterval)
	warnings, err2 := sysctl(hungWarnings)
	if err := errors.Join(err1, err2); err != nil {
		broken("read the detector's settings", err)
		return
	}
	defer func() {
		if err := errors.Join(setSysctl(hungTimeout, timeout), setSysctl(hungInterval, interval), setSysctl(hungWarnings, warnings)); err != nil {
			broken("set the detector back", err)
		}
	}()

	cid := strings.Repeat("0239beef", 8)
	dir := "/sys/fs/cgroup/cri-containerd-" + cid + ".scope"
	if err := os.Mkdir(dir, 0o755); err != nil {
		g.skip(axis, plants, "no cgroup v2 hierarchy to make a container's cgroup in")
		return
	}
	defer removeCgroups(dir)
	cg, err := os.Open(dir)
	if err != nil {
		broken("the container's cgroup", err)
		return
	}
	defer cg.Close()
	fs, err := os.Open(mnt)
	if err != nil {
		broken("the ext4", err)
		return
	}
	defer fs.Close()
	if err := unix.IoctlSetInt(int(fs.Fd()), freezeFS, 0); err != nil {
		broken("freeze the ext4", err)
		return
	}
	frozen := true
	thaw := func() {
		if frozen {
			frozen = false
			_ = unix.IoctlSetInt(int(fs.Fd()), thawFS, 0)
		}
	}
	defer thaw()
	cmd := exec.Command("mkdir", filepath.Join(mnt, "never"))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	if err := cmd.Start(); err != nil {
		broken("the process that hangs", err)
		return
	}
	defer cmd.Wait()
	defer thaw() // before the wait

	if err := errors.Join(setSysctl(hungInterval, 1), setSysctl(hungTimeout, 1)); err != nil {
		broken("set the detector to a second", err)
		return
	}
	found, countErr := sysctl(hungFound) // none is told in the first second
	from := time.Now()
	time.Sleep(hostHungFor)
	// The detector runs once a second, and the kernel's count goes just before
	// its event: read again if it moved while the summary was made.
	var s *pb.SummarizeResponse
	kernel := -1
	for range 10 {
		before, _ := sysctl(hungFound)
		if s = summary(from, time.Now()); s == nil {
			return
		}
		if after, _ := sysctl(hungFound); after == before {
			kernel = after - found
			break
		}
	}
	thaw()
	n := count(s)
	var mine *pb.NodeHostEventRow
	for _, r := range n.Rows {
		if r.Owner.GetContainerId() == cid {
			mine = r
		}
	}
	g.check(axis, plants, n.Count != nil && mine != nil && mine.Event.Thread == "mkdir" && mine.Count >= 2 && mine.Count <= 5,
		"2 to 5 reports of mkdir in "+cid[:12], hostSay(n))
	if countErr == nil {
		g.check(axis, "the reports are as many as the kernel counted", n.Count != nil && kernel >= 0 && *n.Count == uint64(kernel), strconv.Itoa(kernel), hostSay(n))
	}

	from = time.Now()
	if err := setSysctl(hungTimeout, 0); err != nil {
		broken("turn the detector off", err)
		return
	}
	if s = summary(from, time.Now()); s == nil {
		return
	}
	n = count(s)
	g.check(axis, "with the detector off there is no zero", n.Count == nil &&
		n.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED_IN_KERNEL, "DISABLED_IN_KERNEL", hostSay(n))
}
