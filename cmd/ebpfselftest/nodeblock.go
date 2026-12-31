//go:build linux && ebpf

package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/nodeblock.c
var nodeBlockSource []byte

// ─── nodeblock: how long a disk takes, and whose requests they are (#238) ───
//
// Two disks of the case's own, on loop devices, so that nobody else's request is on them. The
// kernel counts both sides by itself: /sys/block/<disk>/stat, and io.stat of each cgroup.

func checkNodeBlock(g *grader, _ int) {
	const axis = "nodeblock"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "whose requests a disk has", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeblock-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodeblock", nodeBlockSource, []string{"-O1"})
	if err != nil {
		broken("build nodeblock.c", err)
		return
	}
	raw := filepath.Join(dir, "raw.img")
	if err := os.WriteFile(raw, make([]byte, 16*oneMiB), 0o600); err != nil {
		broken("an image", err)
		return
	}
	bare, err := loopOver(raw)
	if err != nil {
		broken("a disk", err)
		return
	}
	defer bare.Close()
	mnt := filepath.Join(dir, "disk")
	fs, undo, err := diskOn(filepath.Join(dir, "disk.img"), mnt, 256*oneMiB)
	if err != nil {
		broken("a filesystem", err)
		return
	}
	defer undo()

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodeblock-%d", os.Getpid())
	defer removeCgroups(base)
	reader := nodePod{base: base, uid: fmt.Sprintf("%08x-0238-4b12-8c4e-000000000001", os.Getpid()), cid: strings.Repeat("02400001", 8)}
	writer := nodePod{base: base, uid: fmt.Sprintf("%08x-0238-4b12-8c4e-000000000002", os.Getpid()), cid: strings.Repeat("02400002", 8)}
	if err := firstErr(reader.mkdir(), writer.mkdir()); err != nil {
		broken("the pods", err)
		return
	}
	defer reader.rmdir()
	defer writer.rmdir()
	// memory with it: a page's writer is known by both.
	noIO := ""
	for _, p := range []nodePod{reader, writer} {
		if why := giveController(filepath.Dir(p.dir()), "io"); why != "" {
			noIO = "the kernel does not count io by cgroup: " + why
		} else if why := giveController(filepath.Dir(p.dir()), "memory"); why != "" {
			noIO = "the kernel does not count memory by cgroup: " + why
		}
	}
	run := func(p nodePod, args ...string) error {
		cg, err := os.Open(p.dir())
		if err != nil {
			return err
		}
		defer cg.Close()
		cmd := exec.Command(bin, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		return cmd.Run()
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Interference: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer func() { _ = rec.Close() }()
	read := func(from time.Time, disk string) (*pb.ReadInterferenceResponse, *pb.NodeDiskTime) {
		res := rec.ReadInterference(&pb.ReadInterferenceRequest{From: timestamppb.New(from), Top: 200})
		for _, d := range res.Disks {
			if d.All.Device == disk {
				return res, d
			}
		}
		return res, &pb.NodeDiskTime{All: &pb.NodeDiskUse{}}
	}
	if res, _ := read(time.Now(), ""); res.DiskNotTold != "" {
		broken("watch the disks", fmt.Errorf("%s", res.DiskNotTold))
		return
	}
	issuedBy := func(d *pb.NodeDiskTime, p nodePod) *pb.NodeDiskUse {
		for _, i := range d.Issuers {
			if i.Owner.PodUid == p.uid {
				return i
			}
		}
		return &pb.NodeDiskUse{}
	}

	// ── a pod that reads a disk ──
	const size, times = 8192, 2000
	disk := filepath.Base(bare.Name())
	before, err1 := diskStat(disk)
	from := time.Now()
	err2 := run(reader, "read", bare.Name(), strconv.Itoa(size), strconv.Itoa(times))
	after, err3 := diskStat(disk)
	if err := firstErr(err1, err2, err3); err != nil {
		broken("read a disk", err)
		return
	}
	res, d := read(from, disk)
	reads, kernel := d.All.GetReads(), after.since(before)
	g.check(axis, "a disk that a pod reads: the reads, and their bytes, are the kernel's own count of them",
		kernel.reads >= times && reads.GetRequests() == kernel.reads && reads.GetBytes() == kernel.readBytes,
		fmt.Sprintf("%d reads of %d bytes", kernel.reads, kernel.readBytes), fmt.Sprint(reads))
	took := float64(reads.GetQueuedNs()+reads.GetDeviceNs()) / 1e6
	// The kernel's is in ms, and so is what each CPU has left over.
	g.check(axis, "  their time, queued and at the disk, is the kernel's", took > 0 && took <= float64(kernel.readMs)*1.1+3 && took >= float64(kernel.readMs)*0.7-3,
		fmt.Sprintf("%dms, in its steps", kernel.readMs), fmt.Sprintf("%.1fms, %.1f of it at the disk", took, float64(reads.GetDeviceNs())/1e6))
	var hist uint64
	for _, n := range d.ReadHistogram {
		hist += n
	}
	g.check(axis, "  the histogram has every one, and none is left open", hist == reads.GetRequests() && d.Open == 0, fmt.Sprint(reads.GetRequests()), fmt.Sprintf("%d, %d open", hist, d.Open))
	g.check(axis, "  it says whether the kernel tells whose they are", (res.DiskOwnersNotTold == "") == (noIO == ""), fmt.Sprintf("told, or why not: %q", noIO), fmt.Sprintf("%q", res.DiskOwnersNotTold))
	if noIO != "" {
		g.skip(axis, "whose they are", noIO)
	} else {
		var row *pb.NodeHeld
		for _, h := range res.Held {
			if h.Owner.PodUid == reader.uid {
				row = h
			}
		}
		its := issuedBy(d, reader).GetReads()
		stat, err := ioStat(reader.dir(), disk)
		if err != nil {
			broken("the kernel's count of the pod", err)
			return
		}
		g.check(axis, "  they are the pod's, by its io.stat", its.GetRequests() == stat["rios"] && its.GetBytes() == stat["rbytes"] && its.GetRequests() >= times,
			fmt.Sprintf("%d reads, %d bytes", stat["rios"], stat["rbytes"]), fmt.Sprint(its))
		g.check(axis, "  its own row has them as well", len(row.GetDisks()) == 1 && row.Disks[0].Device == disk && row.Disks[0].Reads.GetRequests() == its.GetRequests(),
			fmt.Sprint(disk, " ", its), fmt.Sprint(row.GetDisks()))
	}

	// ── the same reads, with another pod's on the disk ──
	if noIO == "" {
		mean := func(r *pb.NodeDiskRequests) float64 {
			return float64(r.GetDeviceNs()) / 1e3 / float64(max(r.GetRequests(), 1))
		}
		alone := mean(reads)
		from = time.Now()
		hog := make(chan error, 1)
		go func() { hog <- run(writer, "read", bare.Name(), strconv.Itoa(oneMiB), "3000") }()
		err := run(reader, "read", bare.Name(), strconv.Itoa(size), strconv.Itoa(times))
		if err := firstErr(err, <-hog); err != nil {
			broken("read a disk from two pods", err)
			return
		}
		_, d = read(from, disk)
		g.check(axis, "another pod reads the same disk, much more at a time: the disk takes longer over a request, and the other pod is the first of those that keep it",
			mean(d.All.GetReads()) > 1.5*alone && len(d.Issuers) == 2 && d.Issuers[0].Owner.PodUid == writer.uid && d.Issuers[1].Reads.GetRequests() == times,
			fmt.Sprintf("over %.1fus a request, and the other pod first", 1.5*alone), fmt.Sprintf("%.1fus, %v", mean(d.All.GetReads()), d.Issuers))
	}

	// ── a pod that writes into pages, and somebody else who has them written ──
	disk, err = diskOf(mnt)
	if err != nil {
		broken("the filesystem's disk", err)
		return
	}
	const mib = 32
	before, err1 = diskStat(disk)
	from = time.Now()
	err2 = run(writer, "write", filepath.Join(mnt, "file"), strconv.Itoa(mib))
	err3 = syncAll(mnt)
	after, err4 := diskStat(disk)
	if err := firstErr(err1, err2, err3, err4); err != nil {
		broken("write a file", err)
		return
	}
	_, d = read(from, disk)
	kernel = after.since(before)
	writes := d.All.GetWrites()
	g.check(axis, "a disk that a pod's pages are written to later: the writes are the kernel's count", kernel.writeBytes >= mib*oneMiB && writes.GetRequests()+d.All.GetOthers().GetRequests() >= kernel.writes && writes.GetBytes() == kernel.writeBytes,
		fmt.Sprintf("%d writes of %d bytes", kernel.writes, kernel.writeBytes), fmt.Sprintf("%v, and %v", writes, d.All.GetOthers()))
	its := issuedBy(d, writer).GetWrites()
	switch {
	case noIO != "" || fs != "ext4":
		why := noIO
		if why == "" {
			why = fs + " does not say whose page it was"
		}
		g.check(axis, "  whose they are is not told where the kernel does not say: "+why, its.GetBytes() == 0 && d.Unattributed.GetWrites().GetBytes() >= mib*oneMiB,
			"32 MiB or more unattributed", fmt.Sprintf("%v, unattributed %v", its, d.Unattributed.GetWrites()))
	default:
		stat, err := ioStat(writer.dir(), disk)
		if err != nil {
			broken("the kernel's count of the pod", err)
			return
		}
		g.check(axis, "  they are the pod's, and not of who had them written", its.GetBytes() == stat["wbytes"] && its.GetBytes() >= mib*oneMiB && its.GetRequests() == stat["wios"],
			fmt.Sprintf("%d writes, %d bytes", stat["wios"], stat["wbytes"]), fmt.Sprint(its))
		sum := its.GetBytes() + d.Unattributed.GetWrites().GetBytes()
		for _, i := range d.Issuers {
			if i.Owner.PodUid != writer.uid {
				sum += i.Writes.GetBytes()
			}
		}
		g.check(axis, "  the journal's are nobody's, and the parts are the whole", d.Unattributed.GetWrites().GetBytes() > 0 && sum+d.OtherIssuers.GetWrites().GetBytes() == writes.GetBytes(),
			fmt.Sprint(writes.GetBytes()), fmt.Sprintf("%d, unattributed %v", sum, d.Unattributed.GetWrites()))
	}
}

type diskCount struct{ reads, readBytes, readMs, writes, writeBytes uint64 }

func (a diskCount) since(b diskCount) diskCount {
	return diskCount{a.reads - b.reads, a.readBytes - b.readBytes, a.readMs - b.readMs, a.writes - b.writes, a.writeBytes - b.writeBytes}
}

func diskStat(disk string) (c diskCount, err error) {
	b, err := os.ReadFile("/sys/block/" + disk + "/stat")
	if err != nil {
		return c, err
	}
	var skip uint64
	_, err = fmt.Sscan(string(b), &c.reads, &skip, &c.readBytes, &c.readMs, &c.writes, &skip, &c.writeBytes)
	c.readBytes, c.writeBytes = c.readBytes*512, c.writeBytes*512
	return c, err
}

// diskOf is the block device a directory is on.
func diskOf(dir string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return "", err
	}
	to, err := os.Readlink(fmt.Sprintf("/sys/dev/block/%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev)))
	return filepath.Base(to), err
}

func syncAll(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Syncfs(int(f.Fd()))
}

// ioStat is a cgroup's own count of one disk.
func ioStat(dir, disk string) (map[string]uint64, error) {
	dev, err := os.ReadFile("/sys/block/" + disk + "/dev")
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "io.stat"))
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != strings.TrimSpace(string(dev)) {
			continue
		}
		for _, kv := range f[1:] {
			if k, v, ok := strings.Cut(kv, "="); ok {
				if out[k], err = strconv.ParseUint(v, 10, 64); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}
