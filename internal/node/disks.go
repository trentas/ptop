package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Who writes to the machine's disks, and where (#240). The kernel counts pages by
// cgroup and file (programs/nodedisk.bpf.c). What kind of place a file is in is told
// here, by its path, as an interval ends: a pod's directories go with the pod.

const (
	layer      = pb.NodeDiskPlace_NODE_DISK_PLACE_CONTAINER_LAYER
	emptyDir   = pb.NodeDiskPlace_NODE_DISK_PLACE_EMPTYDIR
	persistent = pb.NodeDiskPlace_NODE_DISK_PLACE_PERSISTENT_VOLUME
	hostPath   = pb.NodeDiskPlace_NODE_DISK_PLACE_HOSTPATH
	logs       = pb.NodeDiskPlace_NODE_DISK_PLACE_CONTAINER_LOGS
	images     = pb.NodeDiskPlace_NODE_DISK_PLACE_IMAGE_LAYERS
	blocks     = pb.NodeDiskPlace_NODE_DISK_PLACE_DEVICE
	nodeOther  = pb.NodeDiskPlace_NODE_DISK_PLACE_NODE_OTHER
	nowhere    = pb.NodeDiskPlace_NODE_DISK_PLACE_UNSPECIFIED

	diskWrite = pb.NodeEventKind_NODE_EVENT_KIND_DISK_WRITE

	// maxDiskRows is what is kept of an interval, the most written first. The rest
	// is one row a filesystem.
	maxDiskRows    = 128
	maxDiskFiles   = 5
	defaultWriters = 10
	maxWriters     = 100
	mostDiskFiles  = 10 // of a writer, in an answer
)

// mountPoint is a line of a mount table.
type mountPoint struct {
	device, root, point, fs string
	options                 string // the filesystem's own
}

// mountPoints are a table's. Its paths have spaces and the like in octal.
func mountPoints(table []byte) (out []mountPoint) {
	plain := func(s string) string {
		if !strings.Contains(s, `\`) {
			return s
		}
		u, err := strconv.Unquote(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`)
		if err != nil {
			return s
		}
		return u
	}
	for line := range strings.Lines(string(table)) {
		mount, sb, ok := strings.Cut(line, " - ")
		f, s := strings.Fields(mount), strings.Fields(sb)
		if ok && len(f) >= 6 && len(s) >= 1 {
			out = append(out, mountPoint{device: f[2], root: plain(f[3]), point: plain(f[4]), fs: s[0], options: plain(s[len(s)-1])})
		}
	}
	return out
}

// under is p on the machine, when the mount has it.
func (m mountPoint) under(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, strings.TrimSuffix(m.root, "/"))
	if !ok || rest != "" && rest[0] != '/' {
		return "", false
	}
	return path.Join(m.point, rest), true
}

var (
	// A volume's directory, under the kubelet's wherever that is (--root-dir).
	podVolume = regexp.MustCompile(`/pods/([0-9a-fA-F-]{8,})/volumes/([^/~]+)~([^/]+)/([^/]+)(/|$)`)
	podLogDir = regexp.MustCompile(`/log/pods/([^/_]+)_([^/_]+)_([0-9a-fA-F-]{8,})/([^/]+)(/|$)`)
	// Where Docker and Podman keep what a container prints, with its settings.
	containerDir = regexp.MustCompile(`/(?:docker/containers|overlay-containers)/([0-9a-f]{64})(/|$)`)
	runtimeStore = regexp.MustCompile(`/io\.containerd\.(snapshotter|content)\.v1\.[^/]+(/|$)|/(docker|containers/storage)/(overlay2?|overlay-images|overlay-layers|image|tmp|btrfs|zfs|vfs|aufs)(/|$)`)
)

// placeOf finds where on the machine a directory of a device's filesystem is, and by
// which of its mounts.
func placeOf(mounts []mountPoint, device, dir string) (m mountPoint, on string, ok bool) {
	volume := false
	for _, c := range mounts {
		if c.device != device {
			continue
		}
		p, under := c.under(dir)
		if !under {
			continue
		}
		// A volume that is a filesystem or a directory from elsewhere is mounted at
		// the pod's directory, and at its plugin's too. Otherwise it is the mount
		// that has the most of the filesystem.
		v := podVolume.MatchString(c.point)
		if !ok || v && !volume || v == volume && !v && len(c.root) < len(m.root) || v && volume && len(c.root) > len(m.root) {
			m, on, ok, volume = c, p, true, v || volume
		}
	}
	return m, on, ok
}

// diskWriter is who wrote where: the key rows are added up by.
type diskWriter struct {
	interval  time.Duration
	cgroup    uint64 // 0 of CONTAINER_LOGS whose container is not known
	of        string // of CONTAINER_LOGS: the pod, or the container
	device    bpf.NodeDevice
	place     pb.NodeDiskPlace
	volume    string
	container string
	by        uint64 // of CONTAINER_LOGS: the writer's cgroup
	omitted   bool
}

type diskSum struct {
	diskWriter
	owner       *pb.NodeOwner
	w           *pb.NodeDiskWrite
	first, last time.Duration
	dirs        map[string]uint64
}

// diskWrites adds up the rows of the kernel, by who wrote them and the kind of place.
func (o *owners) diskWrites(rows []bpf.NodeDiskWrite) []*diskSum {
	if len(rows) == 0 {
		return nil
	}
	var mounts []mountPoint
	tables, _ := o.mounts(1)
	for _, t := range tables[:min(1, len(tables))] {
		mounts = mountPoints(t)
	}
	type where struct {
		device bpf.NodeDevice
		dir    string
	}
	type found struct {
		m  mountPoint
		on string
		ok bool
	}
	places := map[where]found{}
	sums := map[diskWriter]*diskSum{}
	for _, row := range rows {
		if row.Bytes == 0 {
			continue
		}
		who := o.of(row.CgroupID)
		k := diskWriter{interval: row.Interval, cgroup: row.CgroupID, device: row.Device}
		dir := row.Place
		if row.Blocks {
			dir = "/"
		}
		at, seen := places[where{row.Device, dir}]
		if !seen && dir != "" {
			at.m, at.on, at.ok = placeOf(mounts, row.Device.String(), dir)
			places[where{row.Device, dir}] = at
		}
		if !at.ok && row.Blocks { // the disk itself, or a filesystem ptop does not see mounted
			at = found{}
		}
		owner := who
		if k.place = blocks; !row.Blocks {
			k.place = nowhere
			if at.ok {
				k.place, k.volume, k.container, owner = o.diskPlace(at.on, who)
			}
			if owner != who {
				k.by, k.cgroup, k.of = row.CgroupID, owner.CgroupId, owner.PodUid+owner.ContainerId
			}
		}
		s := sums[k]
		if s == nil {
			s = &diskSum{diskWriter: k, owner: owner, first: row.First, last: row.Last, dirs: map[string]uint64{}, w: &pb.NodeDiskWrite{
				Device: o.devices.name(row.Device), Filesystem: at.m.fs, Mount: utf8(at.m.point), Place: k.place, Volume: utf8(k.volume), LogContainer: utf8(k.container),
			}}
			if owner != who {
				s.w.Writer = who
			}
			sums[k] = s
		}
		s.w.Bytes += row.Bytes
		s.w.EstimatedBytes += row.Sampled
		s.first, s.last = min(s.first, row.First), max(s.last, row.Last)
		if dir != "" && !row.Blocks && !row.PlaceCut {
			on := at.on
			if !at.ok {
				on = dir
			}
			s.dirs[on] += row.Bytes
		}
		if row.File != "" {
			name := row.File
			if at.ok {
				name, _ = at.m.under(row.File)
			}
			s.w.Files = append(s.w.Files, &pb.NodeFileWrite{Path: utf8(name), PathCut: row.FileCut, Bytes: row.Bytes})
		}
	}
	return cutDisks(slices.Collect(maps.Values(sums)))
}

// cutDisks leaves each interval maxDiskRows writers, and one row a filesystem for the
// rest; and each writer its directory and maxDiskFiles files.
func cutDisks(all []*diskSum) (out []*diskSum) {
	slices.SortFunc(all, func(a, b *diskSum) int {
		return cmp.Or(cmp.Compare(a.interval, b.interval), cmp.Compare(b.w.Bytes, a.w.Bytes), cmp.Compare(a.cgroup, b.cgroup), cmp.Compare(a.place, b.place), cmp.Compare(a.volume, b.volume))
	})
	rest := map[diskWriter]*diskSum{}
	n := 0
	for i, s := range all {
		if i == 0 || all[i-1].interval != s.interval {
			n = 0
		}
		if n++; n > maxDiskRows {
			k := diskWriter{interval: s.interval, device: s.device, omitted: true}
			o := rest[k]
			if o == nil {
				o = &diskSum{diskWriter: k, owner: machine, first: s.first, w: &pb.NodeDiskWrite{Device: s.w.Device, Filesystem: s.w.Filesystem, Mount: s.w.Mount}}
				rest[k] = o
				out = append(out, o)
			}
			o.w.OmittedWriters++
			o.w.Bytes += s.w.Bytes
			o.w.EstimatedBytes += s.w.EstimatedBytes
			o.first, o.last = min(o.first, s.first), max(o.last, s.last)
			continue
		}
		s.w.Directory, s.w.DirectoryBytes = most(s.dirs)
		s.w.Files = topFiles(s.w.Files, maxDiskFiles)
		out = append(out, s)
	}
	return out
}

func most(dirs map[string]uint64) (dir string, bytes uint64) {
	for d, n := range dirs {
		if n > bytes || n == bytes && d < dir {
			dir, bytes = d, n
		}
	}
	return utf8(dir), bytes
}

// topFiles adds up the files of one path, and leaves the n with the most.
func topFiles(files []*pb.NodeFileWrite, n int) (out []*pb.NodeFileWrite) {
	by := map[string]*pb.NodeFileWrite{}
	for _, f := range files {
		if had := by[f.Path]; had != nil {
			had.Bytes += f.Bytes
			continue
		}
		by[f.Path] = f
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b *pb.NodeFileWrite) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Path, b.Path))
	})
	return out[:min(n, len(out))]
}

// diskPlace says what kind of place a directory of the machine is for who writes in
// it, and whose what is written is.
func (o *owners) diskPlace(dir string, who *pb.NodeOwner) (place pb.NodeDiskPlace, volume, container string, owner *pb.NodeOwner) {
	inside := who.PodUid != "" || who.ContainerId != ""
	if m := podLogDir.FindStringSubmatch(dir); m != nil && (!inside || who.PodUid == m[3]) {
		if who.PodUid != m[3] {
			who = o.pod(m[3])
			who.PodNamespace, who.PodName = m[1], m[2] // the pod can be gone
		}
		return logs, "", m[4], who
	}
	if m := containerDir.FindStringSubmatch(dir); m != nil && (!inside || who.ContainerId == m[1]) {
		if who.ContainerId != m[1] {
			whose := o.find(func(c *pb.NodeOwner) bool { return c.ContainerId == m[1] })
			if whose == nil {
				whose = &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER, ContainerId: m[1]}
			}
			who = whose
		}
		return logs, "", "", who
	}
	if m := podVolume.FindStringSubmatch(dir); m != nil {
		switch m[3] {
		case "empty-dir":
			return emptyDir, m[4], "", who
		case "configmap", "secret", "projected", "downward-api":
			return nodeOther, "", "", who
		}
		return persistent, m[4], "", who
	}
	switch {
	case runtimeStore.MatchString(dir) && inside:
		return layer, "", "", who
	case runtimeStore.MatchString(dir):
		return images, "", "", who
	case inside:
		return hostPath, "", "", who
	case who.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED:
		return nowhere, "", "", who // it may have been a container
	}
	return nodeOther, "", "", who
}

// event is a sum on the wire's terms, but for its times, as counted has them.
func (s *diskSum) event(every time.Duration, boot time.Time) *pb.NodeEvent {
	at := func(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(boot.Add(d)) }
	return &pb.NodeEvent{
		Time: at(s.first), Kind: diskWrite, Owner: s.owner, Detail: &pb.NodeEvent_DiskWrite{DiskWrite: s.w},
		Counted: &pb.NodeCounted{
			IntervalStart: at(s.interval), IntervalNs: uint64(every), Count: s.w.Bytes / uint64(os.Getpagesize()), First: at(s.first), Last: at(s.last),
		},
	}
}

// readDisks files what was written in the intervals that have ended, and returns that
// of the ones that have not, if it is wanted. The caller holds aggMu, and not mu.
func (r *Recorder) readDisks(wanted bool) (open []openEvent) {
	r.mu.Lock()
	on := r.rings[disks] != nil
	r.mu.Unlock()
	if !on {
		return nil
	}
	ended, still, err := r.src.DiskWrites(sinceBoot()-countedSettle, wanted)
	if err != nil {
		r.diskErr.Do(func() { fmt.Fprintf(os.Stderr, "[ptop] node: reading what was written to the disks: %v\n", err) })
	}
	done, going := r.owners.diskWrites(ended), r.owners.diskWrites(still)
	r.mu.Lock()
	defer r.mu.Unlock()
	boot := r.clock.base
	for n, sums := range [][]*diskSum{done, going} {
		for _, s := range sums {
			ev := s.event(r.src.AggInterval(), boot)
			msg, err := proto.Marshal(ev)
			if err != nil {
				continue
			}
			if last := boot.Add(s.last); n == 1 {
				open = append(open, openEvent{event1{last, msg}, disks})
			} else {
				r.file(ev, last, msg)
			}
		}
	}
	return open
}

// CheckDisks refuses a request that would be answered with something other than what
// it asks for.
func CheckDisks(req *pb.ReadDisksRequest) error {
	if req.Top > maxWriters {
		return fmt.Errorf("top of %d is over the most, %d", req.Top, maxWriters)
	}
	return CheckSummary(&pb.SummarizeRequest{From: req.From, To: req.To, PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// ReadDisks adds up what was written in a window, by filesystem and writer.
func (r *Recorder) ReadDisks(ctx context.Context, req *pb.ReadDisksRequest) (*pb.ReadDisksResponse, error) {
	defer r.answering()()
	class := disks
	v, err := r.window(ctx, r.asked(req.From, req.To), []pb.NodeEventClass{class}, nil)
	if err != nil {
		return nil, err
	}
	out := &pb.ReadDisksResponse{
		From: timestamppb.New(v.from), To: timestamppb.New(v.to), IntervalNs: uint64(v.every), Ptop: r.opts.Build, Budget: v.budget,
		Coverage: &pb.NodeClassCoverage{Class: class, Ring: v.rings[class], Sheds: v.wireSheds(&class), Losses: v.wireLosses(&class)},
	}
	if since, on := v.since[class]; on {
		out.Coverage.CoveredFrom = timestamppb.New(since)
	}
	i, _ := kindOf(diskWrite)
	out.Absence, out.Detail = v.status(i)

	var events []*pb.NodeEvent
	for _, e := range v.events {
		ev := &pb.NodeEvent{}
		if err := proto.Unmarshal(e.msg, ev); err != nil {
			return nil, err
		}
		if v.meets(ev.Counted.IntervalStart.AsTime(), ev.Counted.IntervalStart.AsTime().Add(v.every)) {
			events = append(events, ev)
		}
	}
	var mine func(*pb.NodeOwner) bool
	named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, events)
	if len(named) > 0 {
		mine = func(o *pb.NodeOwner) bool {
			return slices.ContainsFunc(named, func(w *workload) bool { return w.matches(o) })
		}
		events = slices.DeleteFunc(events, func(ev *pb.NodeEvent) bool {
			return !mine(ev.Owner)
		})
	}
	top := int(req.Top)
	if top == 0 {
		top = defaultWriters
	}
	out.Filesystems = sumDisks(events, top)
	now := r.clock.now()
	r.levels.take(now, v.every, r.opts.RingAge, true)
	to := v.to
	if !to.Before(v.asked) { // up to now: as it is once the rest has been read
		to = now
	}
	r.levels.held(out, now, top, r.owners.devices.named, r.owners, mine)
	r.levels.into(out, v.from, to, v.every, r.owners.devices.named, r.owners, mine)
	slices.SortStableFunc(out.Filesystems, func(a, b *pb.NodeDiskReading) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(fullness(b.Level), fullness(a.Level)), cmp.Compare(a.Device, b.Device))
	})
	return outward(r.clock, out), nil
}

// sumDisks is what the events say of each filesystem.
func sumDisks(events []*pb.NodeEvent, top int) (out []*pb.NodeDiskReading) {
	type writer struct {
		row  *pb.NodeDiskWriter
		dirs map[string]uint64
	}
	type key struct {
		device, owner, by, volume, container string
		place                                pb.NodeDiskPlace
	}
	disks, writers := map[string]*pb.NodeDiskReading{}, map[key]*writer{}
	of := map[*pb.NodeDiskReading][]*writer{}
	for _, ev := range events {
		w := ev.GetDiskWrite()
		d := disks[w.Device]
		if d == nil {
			d = &pb.NodeDiskReading{Device: w.Device}
			disks[w.Device] = d
			out = append(out, d)
		}
		if w.Mount != "" { // as it was last
			d.Filesystem, d.Mount = w.Filesystem, w.Mount
		}
		d.Bytes += w.Bytes
		d.EstimatedBytes += w.EstimatedBytes
		if w.OmittedWriters > 0 {
			d.OmittedWriters += w.OmittedWriters
			d.OmittedBytes += w.Bytes
			continue
		}
		id := func(o *pb.NodeOwner) string {
			return fmt.Sprint(o.GetCgroupId(), " ", o.GetPodUid(), " ", o.GetContainerId())
		}
		k := key{w.Device, id(ev.Owner), id(w.Writer), w.Volume, w.LogContainer, w.Place}
		sum := writers[k]
		if sum == nil {
			sum = &writer{dirs: map[string]uint64{}, row: &pb.NodeDiskWriter{
				First: ev.Counted.First, Last: ev.Counted.Last,
				Write: &pb.NodeDiskWrite{Place: w.Place, Volume: w.Volume, LogContainer: w.LogContainer, Writer: w.Writer},
			}}
			writers[k] = sum
			of[d] = append(of[d], sum)
		}
		sum.row.Owner = ev.Owner // the last one knows the most: a pod's name comes late
		if t := ev.Counted.First; t.AsTime().Before(sum.row.First.AsTime()) {
			sum.row.First = t
		}
		if t := ev.Counted.Last; t.AsTime().After(sum.row.Last.AsTime()) {
			sum.row.Last = t
		}
		to := sum.row.Write
		to.Bytes += w.Bytes
		to.EstimatedBytes += w.EstimatedBytes
		to.Files = append(to.Files, w.Files...)
		if w.Directory != "" {
			sum.dirs[w.Directory] += w.DirectoryBytes
		}
	}
	slices.SortFunc(out, func(a, b *pb.NodeDiskReading) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Device, b.Device))
	})
	for _, d := range out {
		all := of[d]
		slices.SortStableFunc(all, func(a, b *writer) int { return cmp.Compare(b.row.Write.Bytes, a.row.Write.Bytes) })
		for n, w := range all {
			if n >= top {
				d.OmittedWriters++
				d.OmittedBytes += w.row.Write.Bytes
				continue
			}
			w.row.Write.Directory, w.row.Write.DirectoryBytes = most(w.dirs)
			w.row.Write.Files = topFiles(w.row.Write.Files, mostDiskFiles)
			d.Writers = append(d.Writers, w.row)
		}
	}
	return out
}

func fullness(l *pb.NodeDiskLevel) float64 {
	return float64(l.GetUsedBytes()) / float64(max(1, l.GetTotalBytes()))
}

var errDisksSummary = errors.New("the disk-write class has no counts: ReadDisks adds it up")
