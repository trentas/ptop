//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodefull: what a full disk refuses, by pod (#240) ──────────────────────
//
// Two pods write to filesystems with no room left: a volume in memory, a container's
// own layer, a claim's volume, and one where the user is over its quota. Each says how
// many times it was refused. A filesystem on a full thin pool refuses the syncs. /dev/full and an attribute of a cgroup answer ENOSPC with no disk behind
// them: neither may be counted.

//go:embed testdata/nodefull.c
var nodeFullSource []byte

const fullUser = 12401

func checkNodeFull(g *grader, _ int) {
	const axis = "nodefull"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.subtree_control"); err != nil {
		g.skip(axis, "refused writes by pod", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodefull-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil { // another user's program runs from it
		broken("a scratch directory", err)
		return
	}
	bin, err := buildC(dir, "nodefull", nodeFullSource, []string{"-O1"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodefull-%d", os.Getpid())
	defer removeCgroups(base)
	pods := make([]nodePod, 2)
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0240-4f10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0240fc%02d", i), 8)}
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		defer pods[i].rmdir()
	}
	first, second := pods[0], pods[1]

	disk := filepath.Join(dir, "disk")
	fs, undo, err := diskOn(filepath.Join(dir, "disk.img"), disk, 48*oneMiB)
	if err != nil {
		broken("a filesystem", err)
		return
	}
	defer undo()
	const layers = "var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots"
	at := func(p string) string { return filepath.Join(disk, p) }
	volumes := func(p nodePod) string { return "var/lib/kubelet/pods/" + p.uid + "/volumes/kubernetes.io~" }
	memory, claim := at(volumes(first)+"empty-dir/memory"), at(volumes(second)+"csi/pvc-1/mount")
	upper, work, merged := at(layers+"/7/fs"), at(layers+"/7/work"), at("run/merged")
	for _, d := range []string{memory, upper, work, merged, at(layers + "/6/fs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			broken("the directories", err)
			return
		}
	}
	claimFS, undo2, err := diskOn(filepath.Join(dir, "claim.img"), claim, 24*oneMiB)
	if err != nil {
		broken("the claim's filesystem", err)
		return
	}
	defer undo2()
	if err := unix.Mount("tmpfs", memory, "tmpfs", 0, "size=1m,nr_inodes=20"); err != nil {
		broken("a volume in memory", err)
		return
	}
	defer unix.Unmount(memory, unix.MNT_DETACH)
	// An overlay takes no vfat: where that is all there is, its layer is on a tmpfs.
	layerOn, layerFS, unmount := disk, fs, func() {}
	if fs != "ext4" {
		layerOn, layerFS = at("var/lib/containerd"), "tmpfs"
		if err := errors.Join(unix.Mount("tmpfs", layerOn, "tmpfs", 0, "size=2m"),
			os.MkdirAll(upper, 0o755), os.MkdirAll(work, 0o755), os.MkdirAll(at(layers+"/6/fs"), 0o755)); err != nil {
			broken("a layer's filesystem", err)
			return
		}
		defer unix.Unmount(layerOn, unix.MNT_DETACH)
	}
	if err := unix.Mount("overlay", merged, "overlay", 0, "lowerdir="+at(layers+"/6/fs")+",upperdir="+upper+",workdir="+work); err != nil {
		broken("an overlay", err)
		return
	}
	unmount = func() { _ = unix.Unmount(merged, unix.MNT_DETACH) }
	defer unmount()
	quota := filepath.Join(dir, "quota")
	undo3, whyQuota := quotaOn(filepath.Join(dir, "quota.img"), quota)
	defer undo3()
	thinFS, thin, thinLayer, undo4, whyThin, err := thinOn(dir)
	defer undo4()
	if err != nil {
		broken("a filesystem on a full pool", err)
		return
	}
	attribute, undo5, whyCpuset := emptyCpuset(filepath.Join(dir, "cpuset"))
	defer undo5()

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	var runs []*runningPod
	for i, p := range []nodePod{first, second, second} {
		args := []string{}
		if i == 2 {
			args = append(args, fmt.Sprint(fullUser))
		}
		run, err := startIn(p, bin, args...)
		if err != nil {
			broken("a pod", err)
			return
		}
		defer run.stop()
		runs = append(runs, run)
	}
	type plant struct {
		run        int
		what, path string
		n          int
		say        string // "" for what may not be told
	}
	inLayer := fmt.Sprintf("%s %s on %s, the container's layer", deviceUnder(layerOn), layerFS, layerOn)
	inMemory := fmt.Sprintf("%s tmpfs on %s, volume memory", deviceUnder(memory), memory)
	plants := []plant{
		{0, "open", memory, 6, "OPEN ENOSPC, " + inMemory},
		{0, "write", memory + "/1", 5, "WRITE ENOSPC, " + inMemory},
		{0, "writev", memory + "/2", 4, "WRITE ENOSPC, " + inMemory},
		{0, "send", memory + "/3", 3, "WRITE ENOSPC, " + inMemory},
		{1, "write", claim + "/data", 3, fmt.Sprintf("WRITE ENOSPC, %s %s on %s, volume pvc-1", deviceUnder(claim), claimFS, claim)},
		{1, "device", "/dev/full", 9, ""},
	}
	allocates := !strings.Contains(rec.Probe().Detail, "vfs_fallocate is not reached")
	if !allocates {
		g.skip(axis, "a fallocate() refused", "this kernel has vfs_fallocate inlined in the syscall, and ptop says so")
	} else {
		plants = append(plants, plant{0, "allocate", memory + "/4", 2, "ALLOCATE ENOSPC, " + inMemory})
	}
	plants = append(plants, plant{0, "write", merged + "/log", 7, "WRITE ENOSPC, " + inLayer},
		plant{0, "send", merged + "/sent", 4, "WRITE ENOSPC, " + inLayer})
	if allocates {
		plants = append(plants, plant{0, "allocate", merged + "/kept", 5, "ALLOCATE ENOSPC, " + inLayer})
	}
	if whyQuota == nil {
		plants = append(plants, plant{2, "write", quota + "/mine", 8, fmt.Sprintf("WRITE EDQUOT, %s ext4 on %s", deviceUnder(quota), quota)})
	} else {
		g.skip(axis, "a user over its quota", whyQuota.Error())
	}
	if whyThin == nil {
		say := fmt.Sprintf("SYNC ENOSPC, %s %s on %s", deviceUnder(thin), thinFS, thin)
		plants = append(plants, plant{1, "sync", thin + "/data", 2, say})
		if thinFS == "ext4" {
			plants = append(plants, plant{0, "sync", thinLayer + "/data", 3, say + ", the container's layer"})
		}
	} else {
		g.skip(axis, "a sync refused", whyThin.Error())
	}
	if whyCpuset == nil {
		plants = append(plants, plant{1, "attribute", attribute, 4, ""})
	} else {
		g.skip(axis, "an attribute of a cgroup that answers ENOSPC", whyCpuset.Error())
	}

	nextInterval()
	from := time.Now()
	want := map[string]uint64{}
	var total [2]uint64
	for _, p := range plants {
		_, err := fmt.Fprintf(runs[p.run].in, "%s %s %d\n", p.what, p.path, p.n)
		line, err1 := runs[p.run].line()
		if err := errors.Join(err, err1); err != nil || line != fmt.Sprintf("done %d", p.n) {
			broken(p.what+" "+p.path, fmt.Errorf("%q, want %d refused: %w", line, p.n, err))
			return
		}
		if p.say != "" {
			pod := min(p.run, 1)
			want[pods[pod].uid+" "+p.say] += uint64(p.n)
			total[pod] += uint64(p.n)
		}
	}
	unmount() // the container is gone before its interval is read
	time.Sleep(10 * time.Millisecond)
	const kind = pb.NodeEventKind_NODE_EVENT_KIND_WRITE_REFUSED
	req := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: []string{first.uid, second.uid}}
	s, err := rec.Summarize(context.Background(), req)
	if err != nil || len(s.Workloads) != 2 {
		broken("a summary", fmt.Errorf("%d workloads, %v", len(s.GetWorkloads()), err))
		return
	}
	a, b := failCount(s.Workloads[0], kind), failCount(s.Workloads[1], kind)
	if a.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL {
		g.skip(axis, "refused writes by pod", rec.Probe().Detail)
		return
	}
	g.check(axis, "calls a full disk refused, by pod: not /dev/full, nor a cgroup's attribute", failIs(s, a, total[0]) && failIs(s, b, total[1]),
		fmt.Sprintf("%d, %d", total[0], total[1]), failSay(a)+", "+failSay(b))
	_, d, err := nodeDump(rec, &pb.DumpRequest{From: req.From, To: req.To, PodUids: req.PodUids, Kinds: []pb.NodeEventKind{kind}})
	if err != nil {
		broken("a dump", err)
		return
	}
	got, comms := map[string]uint64{}, map[string]bool{}
	for _, ev := range d {
		w := ev.GetWriteRefused()
		say := fmt.Sprintf("%s %s, %s %s on %s", strings.TrimPrefix(w.GetCall().String(), "NODE_REFUSED_CALL_"), w.GetErrno(), w.GetDevice(), w.GetFilesystem(), w.GetMount())
		if w.GetVolume() != "" {
			say += ", volume " + w.GetVolume()
		}
		if w.GetContainerLayer() {
			say += ", the container's layer"
		}
		got[ev.Owner.PodUid+" "+say] += ev.GetCounted().GetCount()
		comms[w.GetComm()] = true
	}
	g.check(axis, "  told with the call, the errno, the device and the mount", maps.Equal(got, want), fmt.Sprint(want), fmt.Sprint(got))
	g.check(axis, "  and the program", len(comms) == 1 && comms["nodefull"], "nodefull", fmt.Sprint(comms))

	_ = rec.Close()
	shedsAlone(g, axis, "a pod that does nothing but small writes costs what looks at writes, and nothing else",
		"[NODE_EVENT_KIND_DISK_WRITE] NODE_SHED_REASON_HARD_STOP [NODE_EVENT_KIND_WRITE_REFUSED] NODE_SHED_REASON_HARD_STOP ", func() bool {
			_, err := fmt.Fprintln(runs[0].in, "flood /dev/null 200000")
			line, err1 := runs[0].line()
			return err == nil && err1 == nil && line == "done 200000"
		})
}

// deviceUnder is the device of a mount as ptop names it.
func deviceUnder(point string) string {
	var st unix.Stat_t
	if err := unix.Stat(point, &st); err != nil {
		return err.Error()
	}
	id := fmt.Sprintf("%d:%d", unix.Major(st.Dev), unix.Minor(st.Dev))
	if to, err := os.Readlink("/sys/dev/block/" + id); err == nil {
		return filepath.Base(to)
	}
	return id
}

// quotaOn mounts an ext4 on which fullUser may have 1 MiB.
func quotaOn(image, dir string) (undo func(), err error) {
	undo = func() {}
	if err := errors.Join(os.WriteFile(image, nil, 0o600), os.Truncate(image, 24*oneMiB), os.MkdirAll(dir, 0o755)); err != nil {
		return undo, err
	}
	if out, err := exec.Command("mkfs.ext4", "-q", "-F", "-b", "4096", "-O", "quota", image).CombinedOutput(); err != nil {
		return undo, fmt.Errorf("mkfs.ext4 -O quota: %v: %s", err, out)
	}
	if out, err := exec.Command("mount", "-o", "loop,usrquota", image, dir).CombinedOutput(); err != nil {
		return undo, fmt.Errorf("no ext4 with quotas here: %s", strings.TrimSpace(string(out)))
	}
	undo = func() { _ = unix.Unmount(dir, unix.MNT_DETACH) }
	if err := os.Chmod(dir, 0o777); err != nil {
		return undo, err
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		return undo, err
	}
	// struct if_dqblk: the limits in KiB, and which of its fields are set.
	q := struct {
		HardBlocks, SoftBlocks, Space, HardInodes, SoftInodes, Inodes, BlockTime, InodeTime uint64
		Valid                                                                               uint32
		_                                                                                   uint32
	}{HardBlocks: 1024, SoftBlocks: 1024, Valid: 1}
	const setQuota = 0x800008 << 8 // Q_SETQUOTA, of USRQUOTA
	dev, err := unix.BytePtrFromString(filepath.Join("/dev", deviceUnder(dir)))
	if err != nil {
		return undo, err
	}
	if _, _, e := unix.Syscall6(unix.SYS_QUOTACTL, setQuota, uintptr(unsafe.Pointer(dev)), fullUser, uintptr(unsafe.Pointer(&q)), 0, 0); e != 0 {
		return undo, fmt.Errorf("quotactl: %w", e)
	}
	return undo, nil
}

// thinOn mounts a filesystem whose image has no room where it is, as a thin volume whose
// pool is full: it takes what is written, and refuses it when it goes to the disk. An
// overlay with its upper directory there is at layer. An older loop device answers EIO
// whatever happened to the image, and no filesystem can tell why: not is that.
func thinOn(dir string) (fs, at, layer string, undo func(), not, err error) {
	pool, at, layer := filepath.Join(dir, "pool"), filepath.Join(dir, "thin"), filepath.Join(dir, "thin-merged")
	var undos []func()
	undo = func() {
		for _, u := range slices.Backward(undos) {
			u()
		}
	}
	if err = errors.Join(os.MkdirAll(pool, 0o755), os.MkdirAll(layer, 0o755), unix.Mount("tmpfs", pool, "tmpfs", 0, "size=12m")); err != nil {
		return
	}
	undos = append(undos, func() { _ = unix.Unmount(pool, unix.MNT_DETACH) })
	fs, undoDisk, err := diskOn(filepath.Join(pool, "image"), at, 24*oneMiB)
	if err != nil {
		return
	}
	undos = append(undos, undoDisk)
	if fs == "ext4" {
		err = errors.Join(os.Mkdir(at+"/lower", 0o755), os.Mkdir(at+"/upper", 0o755), os.Mkdir(at+"/work", 0o755))
		if err = errors.Join(err, unix.Mount("overlay", layer, "overlay", 0, "lowerdir="+at+"/lower,upperdir="+at+"/upper,workdir="+at+"/work")); err != nil {
			return
		}
		undos = append(undos, func() { _ = unix.Unmount(layer, unix.MNT_DETACH) })
	}
	unix.Sync()
	rest, err := os.Create(filepath.Join(pool, "rest"))
	if err != nil {
		return
	}
	defer rest.Close()
	for err == nil {
		_, err = rest.Write(make([]byte, 4096))
	}
	if !errors.Is(err, unix.ENOSPC) {
		return
	}
	f, err := os.Create(filepath.Join(at, "probe"))
	if err != nil {
		return
	}
	defer f.Close()
	if _, err = f.Write(make([]byte, 65536)); err != nil {
		return
	}
	if e := f.Sync(); !errors.Is(e, unix.ENOSPC) {
		not = fmt.Errorf("this kernel's loop device does not say that its image had no room: %v", e)
	}
	return
}

// emptyCpuset is where a process writes to move to a cgroup v1 cpuset that has no CPUs,
// which answers ENOSPC.
func emptyCpuset(dir string) (tasks string, undo func(), err error) {
	undo = func() {}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", undo, err
	}
	if err := unix.Mount("cgroup", dir, "cgroup", 0, "cpuset"); err != nil {
		return "", undo, fmt.Errorf("no cgroup v1 cpuset to be had: %w", err)
	}
	none := filepath.Join(dir, "ptop-selftest-nodefull")
	undo = func() { _ = os.Remove(none); _ = unix.Unmount(dir, unix.MNT_DETACH) }
	return filepath.Join(none, "tasks"), undo, os.Mkdir(none, 0o755)
}
