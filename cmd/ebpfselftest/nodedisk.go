//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodedisk: who writes to the disks, and where (#240) ────────────────────
//
// A filesystem of the case's own stands for the machine's disk, with the directories of a
// kubelet and of containerd on it, and a second one for a claim's volume. Two pods and
// a service of the machine write files whose sizes are the answer. What the
// filesystems write of their own (their metadata) is a place apart.

//go:embed testdata/nodedisk.c
var nodeDiskSource []byte

const oneMiB = 1 << 20

// diskOn makes a filesystem of size bytes in a file, and mounts it at dir: an ext4, or
// a vfat where the kernel has no ext4, or the machine no mkfs for it.
func diskOn(image, dir string, size int64) (fs string, undo func(), err error) {
	for _, fs := range []string{"ext4", "vfat"} {
		if undo, err = mountOn(fs, image, dir, size); !errors.Is(err, unix.ENODEV) && !errors.Is(err, exec.ErrNotFound) {
			return fs, undo, err
		}
	}
	return "", undo, err
}

func mountOn(fs, image, dir string, size int64) (undo func(), err error) {
	undo = func() {}
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, size), os.MkdirAll(dir, 0o755)); err != nil {
		return undo, err
	}
	// Its inode tables are written now, and not by a thread of the kernel's later.
	mkfs := exec.Command("mkfs.ext4", "-q", "-F", "-b", "4096", "-E", "lazy_itable_init=0,lazy_journal_init=0", image)
	if fs == "vfat" {
		mkfs = exec.Command("mkfs.vfat", "-S", "4096", "-s", "1", image)
	}
	if out, err := mkfs.CombinedOutput(); err != nil {
		return undo, fmt.Errorf("mkfs.%s: %w: %s", fs, err, out)
	}
	dev, err := loopOver(image)
	if err != nil {
		return undo, err
	}
	defer dev.Close()
	if err := unix.Mount(dev.Name(), dir, fs, 0, ""); err != nil {
		return undo, fmt.Errorf("mount: %w", err)
	}
	return func() { _ = unix.Unmount(dir, unix.MNT_DETACH) }, nil
}

func checkNodeDisk(g *grader, _ int) {
	const axis = "nodedisk"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.subtree_control"); err != nil {
		g.skip(axis, "what is written, by cgroup", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodedisk-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodedisk", nodeDiskSource, []string{"-O1"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	disk := filepath.Join(dir, "disk")
	fs, undo, err := diskOn(filepath.Join(dir, "disk.img"), disk, 512*oneMiB)
	if err != nil {
		broken("a filesystem", err)
		return
	}
	defer undo()

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodedisk-%d", os.Getpid())
	defer removeCgroups(base)
	pods := make([]nodePod, 2)
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0240-4b10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0240ca%02d", i), 8)}
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		defer pods[i].rmdir()
	}
	first, second := pods[0], pods[1]

	const layers = "var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
	volumes := func(p nodePod) string { return "var/lib/kubelet/pods/" + p.uid + "/volumes/kubernetes.io~" }
	at := func(p string) string { return filepath.Join(disk, p) }
	scratch, memory, output := at(volumes(first)+"empty-dir/scratch"), at(volumes(first)+"empty-dir/memory"), at("var/log/pods/web_shop-1_"+second.uid+"/app")
	claim := at(volumes(second) + "csi/pvc-1/mount")
	upper, work, merged := at(layers+"/7/fs"), at(layers+"/7/work"), at("run/merged")
	for _, d := range []string{scratch, memory, output, upper, work, merged, at(layers + "/6/fs"), at(layers + "/8/fs"), at("srv/data"), at("opt/machine")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			broken("the directories", err)
			return
		}
	}
	// As the kubelet does it: at the plugin's directory, and from there at the pod's.
	global := at("var/lib/kubelet/plugins/kubernetes.io/csi/pvc-1/globalmount")
	_, undo2, err := diskOn(filepath.Join(dir, "claim.img"), global, 128*oneMiB)
	if err != nil {
		broken("the claim's filesystem", err)
		return
	}
	defer undo2()
	if err := errors.Join(os.MkdirAll(claim, 0o755), unix.Mount(global, claim, "", unix.MS_BIND, "")); err != nil {
		broken("the claim's mount", err)
		return
	}
	defer unix.Unmount(claim, unix.MNT_DETACH)
	err = unix.Mount("tmpfs", memory, "tmpfs", 0, "size=64m")
	if fs == "ext4" {
		err = errors.Join(err, unix.Mount("overlay", merged, "overlay", 0, "lowerdir="+at(layers+"/6/fs")+",upperdir="+upper+",workdir="+work))
	} else {
		merged = upper // an overlay takes no vfat
	}
	defer unix.Unmount(memory, unix.MNT_DETACH)
	if merged != upper {
		defer unix.Unmount(merged, unix.MNT_DETACH)
	}
	if err != nil {
		broken("a tmpfs and an overlay", err)
		return
	}

	open := func(what string) *node.Recorder {
		rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Disk: true, AggInterval: failEvery}})
		if err != nil {
			broken(what, err)
		}
		return rec
	}
	restore := bpf.NodeDiskFullForSelftest(1 << 30) // each page is counted, however fast
	rec := open("start the recorder")
	restore()
	if rec == nil {
		return
	}
	defer func() { _ = rec.Close() }()

	service := nodePod{base: base, uid: "", cid: ""}
	host := filepath.Join(base, "containerd.service")
	if err := os.Mkdir(host, 0o755); err != nil {
		broken("the service's cgroup", err)
		return
	}
	defer removeCgroups(host)
	var run [3]*runningPod
	for i, p := range []nodePod{first, second, service} {
		in := p.dir()
		if p.uid == "" {
			in = host
		}
		if run[i], err = startAt(in, bin); err != nil {
			broken("a writer", err)
			return
		}
		defer run[i].stop()
	}
	a, b, runtime := run[0], run[1], run[2]
	var total [3]uint64 // the kernel's own count of each
	do := func(r *runningPod, format string, args ...any) bool {
		_, err := fmt.Fprintf(r.in, format+"\n", args...)
		var said string
		if err == nil {
			said, err = r.line()
		}
		var n uint64
		if err == nil {
			_, err = fmt.Sscanf(said, "done %d", &n)
		}
		if err != nil {
			broken(fmt.Sprintf(format, args...), err)
			return false
		}
		for i := range run {
			if run[i] == r {
				total[i] += n
			}
		}
		return true
	}
	read := func(from *timestamppb.Timestamp, of ...nodePod) *pb.ReadDisksResponse {
		req := &pb.ReadDisksRequest{From: from, Top: 100}
		for _, p := range of {
			req.PodUids = append(req.PodUids, p.uid)
		}
		r, err := rec.ReadDisks(context.Background(), req)
		if err != nil {
			broken("a reading", err)
			return nil
		}
		return r
	}

	const direct = 16 * oneMiB
	nextInterval()
	from := timestamppb.Now()
	if !do(a, "write %s/a.bin %d %d", scratch, 40*oneMiB, oneMiB) ||
		!do(a, "write %s/b.bin %d %d", scratch, 8*oneMiB, 65536) ||
		!do(a, "write %s/tmp %d %d", memory, 32*oneMiB, oneMiB) ||
		!do(a, "write %s/grown %d %d", merged, 12*oneMiB, 4096) ||
		fs == "ext4" && !do(a, "direct %s/direct %d", scratch, direct) || // vfat takes a file that grows through its pages
		!do(a, "again %s/again %d", merged, 1000) ||
		!do(b, "map %s/db %d", claim, 6*oneMiB) ||
		!do(b, "write %s/export %d %d", at("srv/data"), 5*oneMiB, oneMiB) ||
		!do(runtime, "write %s/0.log %d %d", output, 7*oneMiB, 4096) ||
		!do(runtime, "write %s/8/fs/lib %d %d", at(layers), 9*oneMiB, oneMiB) ||
		!do(runtime, "write %s/other %d %d", at("opt/machine"), 3*oneMiB, oneMiB) {
		return
	}
	r := read(from, first)
	if r == nil {
		return
	}
	g.check(axis, "a reading is whole", r.Absence == 0 && len(r.Filesystems) > 0, "whole", fmt.Sprint(r.Absence, " ", r.Detail))
	find := func(r *pb.ReadDisksResponse, mount string, place pb.NodeDiskPlace, pod nodePod) (*pb.NodeDiskReading, *pb.NodeDiskWriter) {
		for _, d := range r.GetFilesystems() {
			for _, w := range d.Writers {
				if d.Mount == mount && w.Write.Place == place && w.Owner.PodUid == pod.uid {
					return d, w
				}
			}
		}
		return nil, nil
	}
	say := func(w *pb.NodeDiskWriter) string {
		if w == nil {
			return "none"
		}
		s := fmt.Sprintf("%d bytes", w.Write.Bytes)
		if v := w.Write.Volume + w.Write.LogContainer; v != "" {
			s += ", " + v
		}
		for _, f := range w.Write.Files {
			s += fmt.Sprintf(", %s %d", strings.TrimPrefix(f.Path, disk+"/"), f.Bytes)
		}
		return s
	}
	check := func(what, mount string, place pb.NodeDiskPlace, pod nodePod, want string) *pb.NodeDiskWriter {
		_, w := find(r, mount, place, pod)
		g.check(axis, what, say(w) == want, want, say(w))
		return w
	}
	rel := func(p string) string { return strings.TrimPrefix(p, disk+"/") }
	var top string
	for _, d := range r.Filesystems {
		if d.Mount == disk && len(d.Writers) > 0 {
			top = fmt.Sprintf("%s %s", d.Filesystem, d.Writers[0].Write.Place)
		}
	}
	g.check(axis, "a pod that writes to a scratch volume: it is where the pod writes the most", top == fs+" NODE_DISK_PLACE_EMPTYDIR", fs+" NODE_DISK_PLACE_EMPTYDIR", top)
	w := check("  to the byte, with its files; what went past the page cache is not there", disk, pb.NodeDiskPlace_NODE_DISK_PLACE_EMPTYDIR, first,
		fmt.Sprintf("%d bytes, scratch, %s/a.bin %d, %s/b.bin %d", 48*oneMiB, rel(scratch), 40*oneMiB, rel(scratch), 8*oneMiB))
	g.check(axis, "  and its directory", w.GetWrite().GetDirectory() == scratch, scratch, w.GetWrite().GetDirectory())
	check("a container's own layer, under an overlay; a page written a thousand times is one", disk, pb.NodeDiskPlace_NODE_DISK_PLACE_CONTAINER_LAYER, first,
		fmt.Sprintf("%d bytes, %s/grown %d", 12*oneMiB+os.Getpagesize(), rel(upper), 12*oneMiB))
	seen := ""
	for _, d := range r.Filesystems {
		if d.Mount != disk && d.Mount != "" || d.Filesystem == "tmpfs" {
			seen += d.Mount + " " + d.Filesystem + " "
		}
	}
	g.check(axis, "a scratch volume in memory is on no disk", seen == "", "", seen)

	if r = read(from, second); r == nil {
		return
	}
	check("a claim's volume, on a filesystem of its own, written through a mapping", claim, pb.NodeDiskPlace_NODE_DISK_PLACE_PERSISTENT_VOLUME, second,
		fmt.Sprintf("%d bytes, pvc-1, %s/db %d", 6*oneMiB, rel(claim), 6*oneMiB))
	check("a path of the machine's", disk, pb.NodeDiskPlace_NODE_DISK_PLACE_HOSTPATH, second, fmt.Sprintf("%d bytes, srv/data/export %d", 5*oneMiB, 5*oneMiB))
	w = check("what a container prints is its pod's, whoever writes it", disk, pb.NodeDiskPlace_NODE_DISK_PLACE_CONTAINER_LOGS, second,
		fmt.Sprintf("%d bytes, app, %s/0.log %d", 7*oneMiB, rel(output), 7*oneMiB))
	who := fmt.Sprintf("%s/%s by %s", w.GetOwner().GetPodNamespace(), w.GetOwner().GetPodName(), filepath.Base(w.GetWrite().GetWriter().GetCgroupPath()))
	g.check(axis, "  with the pod's name, and who does", who == "web/shop-1 by containerd.service", "web/shop-1 by containerd.service", who)

	unix.Sync() // an ext4 marks its metadata as its journal commits, in a thread of the kernel's
	if r = read(from); r == nil {
		return
	}
	unknown, own := "", false
	for _, d := range r.Filesystems {
		for _, w := range d.Writers {
			switch w.Write.Place {
			case pb.NodeDiskPlace_NODE_DISK_PLACE_UNSPECIFIED:
				unknown += d.Device + " " + say(w) + "; "
			case pb.NodeDiskPlace_NODE_DISK_PLACE_DEVICE:
				own = own || d.Mount == disk && len(w.Write.Files) == 0 && w.Write.Directory == ""
			}
		}
	}
	g.check(axis, "what the filesystem writes of its own is the device's, and of no file", own && unknown == "", "true, and nothing whose place is not known", fmt.Sprint(own, " ", unknown))
	check("an image's layers", disk, pb.NodeDiskPlace_NODE_DISK_PLACE_IMAGE_LAYERS, service, fmt.Sprintf("%d bytes, %s/8/fs/lib %d", 9*oneMiB, layers, 9*oneMiB))
	host1 := find1(r, disk, pb.NodeDiskPlace_NODE_DISK_PLACE_NODE_OTHER, host)
	g.check(axis, "anywhere else", say(host1) == fmt.Sprintf("%d bytes, opt/machine/other %d", 3*oneMiB, 3*oneMiB), fmt.Sprintf("%d bytes, opt/machine/other %d", 3*oneMiB, 3*oneMiB), say(host1))

	// The kernel keeps a count of its own of each process, which has the metadata too.
	for i, p := range []nodePod{first, second} {
		var got uint64
		for _, d := range r.Filesystems {
			for _, w := range d.Writers {
				by := w.Owner
				if w.Write.Writer != nil {
					by = w.Write.Writer
				}
				if by.PodUid == p.uid {
					got += w.Write.Bytes
				}
			}
		}
		// O_DIRECT is in the kernel's, and is not seen here.
		want := total[i]
		if i == 0 && fs == "ext4" {
			want -= direct
		}
		g.check(axis, fmt.Sprintf("all that pod %d wrote, by the kernel's own count of its process", i+1), total[i] == 0 || got == want, fmt.Sprint(want), fmt.Sprint(got))
	}
	if !diskSelftestLevels(g, axis, rec, first, disk, []string{scratch, merged}, memory, func(format string, args ...any) bool { return do(a, format, args...) }, read) {
		return
	}
	diskSelftestTables(g, axis, open, &rec, func(format string, args ...any) bool { return do(a, format, args...) }, func(from *timestamppb.Timestamp) *pb.ReadDisksResponse { return read(from, first) }, scratch)
}

// diskSelftestLevels grades how full the disk is, the volume in memory, and what deleted
// files still take, against what the pod did and the kernel's own statfs.
func diskSelftestLevels(g *grader, axis string, rec *node.Recorder, pod nodePod, disk string, dirs []string, memory string, do func(string, ...any) bool, read func(*timestamppb.Timestamp, ...nodePod) *pb.ReadDisksResponse) bool {
	on := func(r *pb.ReadDisksResponse) *pb.NodeDiskReading {
		for _, d := range r.GetFilesystems() {
			if d.Mount == disk {
				return d
			}
		}
		return nil
	}
	now := func() (used int64) {
		var st unix.Statfs_t
		if unix.Statfs(disk, &st) != nil {
			return -1
		}
		return int64(st.Blocks-st.Bfree) * st.Bsize
	}
	time.Sleep(failEvery + 1500*time.Millisecond) // a level taken in between, with nobody asking
	from := timestamppb.Now()
	const wrote, freed = 24 * oneMiB, 40 * oneMiB
	if !do("write %s/new %d %d", dirs[0], wrote, oneMiB) {
		return false
	}
	if err := os.Remove(filepath.Join(dirs[0], "a.bin")); err != nil {
		g.broken(axis, "deleting a file", err)
		return false
	}
	unix.Sync() // ext4 frees as its journal commits
	r := read(from)
	if r == nil {
		return false
	}
	d := on(r)
	grew := int64(d.GetLevel().GetUsedBytes()) - int64(d.GetLevelBefore().GetUsedBytes())
	g.check(axis, "a disk grew by what was written less what was freed, within 1 MiB", d.GetLevelBefore() != nil && math.Abs(float64(grew-(wrote-freed))) < oneMiB,
		fmt.Sprint(wrote-freed), fmt.Sprintf("%d, from %d", grew, d.GetLevelBefore().GetUsedBytes()))
	want := now()
	g.check(axis, "  and it is as full as statfs says, within 1 MiB", math.Abs(float64(int64(d.GetLevel().GetUsedBytes())-want)) < oneMiB, fmt.Sprint(want), fmt.Sprint(d.GetLevel().GetUsedBytes()))
	saw := ""
	for _, v := range r.MemoryVolumes {
		saw += fmt.Sprintf("%s of %s, %d of %d; ", v.Volume, v.Owner.GetPodUid(), v.Level.GetUsedBytes(), v.Level.GetTotalBytes())
	}
	mem := fmt.Sprintf("memory of %s, %d of %d; ", pod.uid, 32*oneMiB, 64*oneMiB)
	g.check(axis, "a scratch volume in memory is told apart, with what is in it", saw == mem, mem, saw)

	const inScratch, inLayer = 7 * oneMiB, 3 * oneMiB
	if !do("hold %s/gone %d", dirs[0], inScratch) || !do("hold %s/gone-too %d", dirs[1], inLayer) || !do("hold %s/gone %d", memory, oneMiB) {
		return false
	}
	unix.Sync()
	held := func(r *pb.ReadDisksResponse) (s string) {
		for _, d := range r.GetFilesystems() {
			for _, u := range d.Unlinked {
				s += fmt.Sprintf("%s %s of %s %d by %d; ", d.Mount, filepath.Base(u.Path), u.Owner.GetPodUid(), u.Bytes, u.Processes)
			}
		}
		return s
	}
	r = read(from, pod)
	want1 := fmt.Sprintf("%s gone of %s %d by 1; %s gone-too of %s %d by 1; ", disk, pod.uid, inScratch, disk, pod.uid, inLayer)
	g.check(axis, "deleted files that a pod holds open, one in its own layer, and none of memory", held(r) == want1 && on(r).GetUnlinkedBytes() == inScratch+inLayer && r.UnlinkedAt != nil, want1, held(r)+strings.Join(r.GetGaps(), "; "))
	if !do("release %s %d", "-", 0) {
		return false
	}
	r = read(from, pod)
	g.check(axis, "  and none once they are closed", r != nil && held(r) == "", "", held(r))
	return true
}

// find1 is the row of a service of the machine's.
func find1(r *pb.ReadDisksResponse, mount string, place pb.NodeDiskPlace, cgroup string) *pb.NodeDiskWriter {
	for _, d := range r.GetFilesystems() {
		for _, w := range d.Writers {
			if d.Mount == mount && w.Write.Place == place && strings.HasSuffix(cgroup, w.Owner.CgroupPath) && w.Owner.CgroupPath != "" {
				return w
			}
		}
	}
	return nil
}

// diskSelftestTables grades what is told with less room than there are files, and past
// the rate that is counted one by one.
func diskSelftestTables(g *grader, axis string, open func(string) *node.Recorder, rec **node.Recorder, do func(string, ...any) bool, read func(*timestamppb.Timestamp) *pb.ReadDisksResponse, dir string) {
	again := func(what string, undos ...func()) bool {
		_ = (*rec).Close()
		next := open(what)
		for _, undo := range undos {
			undo()
		}
		if next == nil {
			return false
		}
		*rec = next
		nextInterval()
		return true
	}
	scratch := func(r *pb.ReadDisksResponse) (bytes, estimated uint64) {
		for _, d := range r.GetFilesystems() {
			for _, w := range d.Writers {
				if w.Write.Place == pb.NodeDiskPlace_NODE_DISK_PLACE_EMPTYDIR {
					bytes, estimated = bytes+w.Write.Bytes, estimated+w.Write.EstimatedBytes
				}
			}
		}
		return bytes, estimated
	}
	if !again("start a recorder with room for 64 files", bpf.NodeDiskKeysForSelftest(64), bpf.NodeDiskFullForSelftest(1<<30)) {
		return
	}
	from := timestamppb.Now()
	page := uint64(os.Getpagesize())
	if !do("many %s/files %d %d", dir, 2000, 500) {
		return
	}
	r := read(from)
	got, _ := scratch(r)
	g.check(axis, "with more files than there is room for, a place's bytes are whole", got == 2000*page && r.GetAbsence() == 0, fmt.Sprint(2000*page), fmt.Sprint(got, " ", r.GetAbsence()))

	if !again("start another", bpf.NodeDiskKeysForSelftest(8)) {
		return
	}
	from = timestamppb.Now()
	for i := range 40 { // more places than there is room for, on a filesystem's top
		top := filepath.Join(dir, "../../../../../../../..", fmt.Sprint("top", i))
		if err := os.MkdirAll(top, 0o755); err != nil {
			g.broken(axis, "a directory", err)
			return
		}
		if !do("write %s/f %d %d", top, 4096, 4096) {
			return
		}
	}
	r = read(from)
	g.check(axis, "with more places than there is room for, it says that some was lost", r.GetAbsence() == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST, "LOST", fmt.Sprint(r.GetAbsence()))

	if !again("start one that samples", bpf.NodeDiskFullForSelftest(16)) {
		return
	}
	from = timestamppb.Now()
	const storm = 96 * oneMiB
	if !do("write %s/storm %d %d", dir, storm, 4096) {
		return
	}
	bytes, estimated := scratch(read(from))
	g.check(axis, "past the rate that is counted, an estimate that says it is one", bytes > storm*85/100 && bytes < storm*115/100 && estimated > storm/4 && estimated <= bytes,
		fmt.Sprintf("about %d, a part of it estimated", storm), fmt.Sprintf("%d, of which %d", bytes, estimated))

	_ = (*rec).Close()
	// On a filesystem whose image is in memory: a slow disk holds the writer for whole
	// readings, as it did on CI, and then there is no load to shed for.
	ram, err := os.MkdirTemp("", "ptop-selftest-nodedisk-ram-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(ram)
	if err := unix.Mount("tmpfs", ram, "tmpfs", 0, "size=200m"); err != nil {
		g.broken(axis, "a tmpfs", err)
		return
	}
	defer unix.Unmount(ram, unix.MNT_DETACH)
	fast := filepath.Join(ram, "fast")
	_, undo, err := diskOn(filepath.Join(ram, "fast.img"), fast, 128*oneMiB)
	if err != nil {
		g.broken(axis, "a filesystem in memory", err)
		return
	}
	defer undo()
	defer bpf.NodeDiskFullForSelftest(1 << 30)() // none sampled: the most a page costs
	shedsAlone(g, axis, "a pod that writes too much for the budget costs the disk writes, and nothing else",
		"[NODE_EVENT_KIND_DISK_WRITE] NODE_SHED_REASON_HARD_STOP ", func() bool { return do("write %s/storm %d %d", fast, 32*oneMiB, 4096) })
}

// shedsAlone has a load that does not pause, past the hard stop of a budget that all the
// rest is under: want is what has to go, and nothing else with it.
//
// The budget is put between what ptop's own process costs here and that with the
// programs: with the first alone past the hard stop all of them do go. So a shed on such a
// reading says nothing, and is taken again.
func shedsAlone(g *grader, axis, what, want string, load func() bool) {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				if !load() {
					return
				}
			}
		}
	}()
	defer func() { close(stop); <-done }()
	var tries string
	for range 4 {
		rec, err := node.Start(node.Options{Budget: node.Budget{MaxCPUPct: 1e6, MaxMemoryBytes: 4 << 30, Every: nodeBudgetEvery}})
		if err != nil {
			g.broken(axis, "start a recorder with no limit", err)
			return
		}
		time.Sleep(time.Second) // the attach's
		var programs, own float64
		const readings = 5
		for range readings {
			time.Sleep(nodeBudgetEvery)
			b := rec.Budget()
			programs += b.GetProgramsCpuPct() / readings
			own += b.GetPtopCpuPct() / readings
		}
		_ = rec.Close()

		var (
			mu     sync.Mutex
			read   []float64 // up to the first shed, and the one that shed
			shed   bool
			ownNow float64 // ptop's own, in that one
			at     atomic.Pointer[node.Recorder]
		)
		// Never under a quarter of the whole, or the burst is spent before the third reading.
		budget := max(own+programs/2, (own+programs)/2) / nodeHardTimes
		rec, err = node.Start(node.Options{Budget: node.Budget{MaxCPUPct: budget, MaxMemoryBytes: 4 << 30, Every: nodeBudgetEvery,
			Reading: func(pct float64, off int) {
				mu.Lock()
				defer mu.Unlock()
				if !shed {
					read, shed = append(read, pct), off > 0
					if r := at.Load(); shed && r != nil {
						ownNow = r.Budget().GetPtopCpuPct()
					}
				}
			}}})
		if err != nil {
			g.broken(axis, "start a recorder with a budget", err)
			return
		}
		at.Store(rec)
		waitUntil(5*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return shed })
		time.Sleep(nodeHardReadings * nodeBudgetEvery) // what else would go with it
		h, _, err := nodeDump(rec, &pb.DumpRequest{})
		_ = rec.Close()
		if err != nil {
			g.broken(axis, "dump", err)
			return
		}
		saw := ""
		for _, s := range h.Sheds {
			saw += fmt.Sprint(s.Kinds, " ", s.Reason, " ")
		}
		mu.Lock()
		due := hardStopDue(read, budget) && ownNow < nodeHardTimes*budget
		say := fmt.Sprintf("(a budget of %.2f%%; it read %.2f, ptop's own %.2f of the last)", budget, read, ownNow)
		mu.Unlock()
		if due || saw == want {
			g.check(axis, what, saw == want, want, saw+say)
			return
		}
		tries += say
	}
	g.check(axis, what, false, "three readings past the hard stop, with ptop's own under it", tries)
}
