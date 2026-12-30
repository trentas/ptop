package node

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// How full the machine's disks are, and what deleted files still take of them (#240).
// The levels are taken each interval, with statfs, and kept as long as the events are:
// what a filesystem grew by in a window is between two of them. The deleted files are
// looked for when it is asked.

const (
	// maxLevels is the filesystems followed, each with its samples of 48 bytes.
	maxLevels = 512
	// maxUnlinked is the descriptors of deleted files looked at in an answer.
	maxUnlinked = 1 << 14
)

// diskLevel is a filesystem's at a time.
type diskLevel struct {
	at                     time.Time
	total, used, available uint64
	inodes, usedInodes     uint64 // inodes 0: it has no fixed number
	asked                  bool   // taken for an answer, between two intervals
}

func (l diskLevel) wire() *pb.NodeDiskLevel {
	out := &pb.NodeDiskLevel{Time: timestamppb.New(l.at), TotalBytes: l.total, UsedBytes: l.used, AvailableBytes: l.available}
	if l.inodes > 0 {
		out.Inodes, out.UsedInodes = &l.inodes, &l.usedInodes
	}
	return out
}

// levelOf is a filesystem that is followed.
type levelOf struct {
	device, fs string // "8:1", "ext4"
}

type levelHistory struct {
	mountPoint
	pod, volume string // of a scratch volume in memory
	taken       []diskLevel
	why         string // the last one could not be taken
}

// unlinkedReader is the kernel's side: *bpf.UnlinkedReader.
type unlinkedReader interface {
	Read() ([]bpf.UnlinkedFile, error)
	Close() error
}

func openUnlinked() (unlinkedReader, error) {
	r, err := bpf.OpenUnlinkedReader()
	if err != nil { // not a nil *UnlinkedReader in an interface
		return nil, err
	}
	return r, nil
}

// diskLevels follows them. Tests have filesystems and descriptors of their own.
type diskLevels struct {
	mounts func() ([]byte, error)
	// statfs reads the filesystem of a mount point of the machine's, device being what
	// is mounted there. errOverMounted: something else is, over it.
	statfs func(point, device string) (diskLevel, error)
	// fd is the file behind a descriptor of a thread's.
	fd           func(tid, fd uint32) (heldFile, error)
	openUnlinked func() (unlinkedReader, error)

	mu       sync.Mutex
	was      map[levelOf]*levelHistory
	next     time.Time
	omitted  int // past maxLevels
	mountErr error
	unlinked unlinkedReader // nil until it is asked for
}

func newDiskLevels(mounts func() ([]byte, error)) *diskLevels {
	return &diskLevels{mounts: mounts, statfs: statDisk, fd: statHeld, openUnlinked: openUnlinked, was: map[levelOf]*levelHistory{}}
}

// noDevice are the filesystems on a disk that have no block device of their own in a
// mount table; images are read-only by design, and always full.
var (
	noDevice = map[string]bool{"btrfs": true, "bcachefs": true, "zfs": true}
	imageFS  = map[string]bool{"squashfs": true, "iso9660": true, "erofs": true, "cramfs": true}
)

// followed is what the filesystem of a mount is, if its level is one to take.
func (m mountPoint) followed() (disk bool, pod, volume string, ok bool) {
	if m.fs == "tmpfs" {
		v := podVolume.FindStringSubmatch(m.point)
		if v == nil || v[3] != "empty-dir" || v[5] != "" {
			return false, "", "", false
		}
		return false, v[1], v[4], true
	}
	return true, "", "", (!strings.HasPrefix(m.device, "0:") || noDevice[m.fs]) && !imageFS[m.fs]
}

// take reads the levels, each interval, or as it is asked.
func (d *diskLevels) take(now time.Time, every, age time.Duration, asked bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !asked && now.Before(d.next) {
		return
	}
	if !asked {
		d.next = now.Add(every)
	}
	table, err := d.mounts()
	if d.mountErr = err; err != nil {
		return
	}
	// The mounts of each filesystem, the ones to name it by first.
	by := map[levelOf][]mountPoint{}
	var order []levelOf
	for _, m := range mountPoints(table) {
		if _, _, _, ok := m.followed(); ok {
			k := levelOf{m.device, m.fs}
			if by[k] == nil {
				order = append(order, k)
			}
			by[k] = append(by[k], m)
		}
	}
	d.omitted = 0
	for _, k := range order {
		h := d.was[k]
		if h == nil {
			if len(d.was) >= maxLevels {
				d.omitted++
				continue
			}
			h = &levelHistory{}
			d.was[k] = h
		}
		slices.SortStableFunc(by[k], func(a, b mountPoint) int {
			// A claim's is named by the pod's directory, as its writes are.
			vol := func(m mountPoint) int {
				if m.root == "/" && podVolume.MatchString(m.point) {
					return 0
				}
				return 1
			}
			return cmp.Or(cmp.Compare(vol(a), vol(b)), cmp.Compare(len(a.root), len(b.root)))
		})
		var level diskLevel
		var err error
		for _, m := range by[k] {
			if level, err = d.statfs(m.point, m.device); err == nil {
				h.mountPoint = m
				_, h.pod, h.volume, _ = m.followed()
				break
			}
		}
		if h.why = ""; err != nil {
			h.mountPoint, h.why = by[k][0], errnoOf(err)
			_, h.pod, h.volume, _ = h.followed()
			continue
		}
		level.at, level.asked = now, asked
		if n := len(h.taken); n > 1 && h.taken[n-1].asked { // the one before it is the interval's
			h.taken = h.taken[:n-1]
		}
		h.taken = append(h.taken, level)
	}
	for k, h := range d.was {
		// One older than the window can begin is kept: it is what the first grew from.
		for len(h.taken) > 1 && now.Sub(h.taken[1].at) > age {
			h.taken = h.taken[1:]
		}
		if by[k] == nil && (len(h.taken) == 0 || now.Sub(h.taken[len(h.taken)-1].at) > age) {
			delete(d.was, k)
		}
	}
}

// between is the last level by the end of a window, no older than its beginning by more
// than an interval, and the one it is held against.
func (h *levelHistory) between(from, to time.Time, every time.Duration) (level, before *pb.NodeDiskLevel) {
	last, first := -1, -1
	for i, l := range h.taken {
		if l.at.After(to) {
			break
		}
		last = i
		if first < 0 || !l.at.After(from) {
			first = i
		}
	}
	if last < 0 || h.taken[last].at.Before(from.Add(-every)) {
		return nil, nil
	}
	if first < last {
		before = h.taken[first].wire()
	}
	return h.taken[last].wire(), before
}

// into adds the levels of a window to an answer. mine is nil for everybody's: a
// workload's has the disks that are there already, and its own volumes.
func (d *diskLevels) into(out *pb.ReadDisksResponse, from, to time.Time, every time.Duration, name func(string) string, o *owners, mine func(*pb.NodeOwner) bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.mountErr != nil {
		out.Gaps = append(out.Gaps, errnoOf(d.mountErr)+": the machine's mount table, and with it how full the disks are")
	}
	if d.omitted > 0 {
		out.Gaps = append(out.Gaps, fmt.Sprintf("%d filesystems past %d are not followed", d.omitted, maxLevels))
	}
	for k, h := range d.was {
		level, before := h.between(from, to, every)
		if h.fs == "tmpfs" {
			if level == nil && h.why == "" {
				continue
			}
			owner := o.pod(h.pod)
			if mine != nil && !mine(owner) {
				continue
			}
			out.MemoryVolumes = append(out.MemoryVolumes, &pb.NodeMemoryVolume{Owner: owner, Volume: utf8(h.volume), Mount: utf8(h.point), Level: level, LevelBefore: before})
		} else {
			d := diskOf(out, name(k.device), mine == nil && (level != nil || h.why != ""))
			if d == nil {
				continue
			}
			if d.Mount == "" {
				d.Filesystem, d.Mount = h.fs, utf8(h.point)
			}
			d.Level, d.LevelBefore = level, before
		}
		if h.why != "" {
			out.Gaps = append(out.Gaps, fmt.Sprintf("%s: how full %s is", h.why, utf8(h.point)))
		}
	}
	slices.Sort(out.Gaps)
	slices.SortFunc(out.MemoryVolumes, func(a, b *pb.NodeMemoryVolume) int {
		return cmp.Or(cmp.Compare(b.Level.GetUsedBytes(), a.Level.GetUsedBytes()), cmp.Compare(a.Mount, b.Mount))
	})
}

// diskOf is the answer's row of a device, a new one if it may be.
func diskOf(out *pb.ReadDisksResponse, device string, may bool) *pb.NodeDiskReading {
	for _, d := range out.Filesystems {
		if d.Device == device {
			return d
		}
	}
	if !may {
		return nil
	}
	d := &pb.NodeDiskReading{Device: device}
	out.Filesystems = append(out.Filesystems, d)
	return d
}

// heldFile is what is behind a descriptor.
type heldFile struct {
	device  string // of the filesystem it is in: an overlay has one of its own
	ino     uint64
	bytes   uint64 // it takes on the disk
	path    string
	deleted bool // still
	mounts  func() []mountPoint
}

// held adds the deleted files that are held open to an answer.
func (d *diskLevels) held(out *pb.ReadDisksResponse, now time.Time, top int, name func(string) string, o *owners, mine func(*pb.NodeOwner) bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var err error
	if d.unlinked == nil {
		d.unlinked, err = d.openUnlinked()
	}
	var all []bpf.UnlinkedFile
	if err == nil {
		all, err = d.unlinked.Read()
	}
	if err != nil {
		out.Gaps = append(out.Gaps, errnoOf(err)+": the deleted files that are held open, which eBPF alone reads")
		return
	}
	out.UnlinkedAt = timestamppb.New(now)
	if len(all) > maxUnlinked {
		out.Gaps = append(out.Gaps, fmt.Sprintf("%d of %d descriptors of deleted files were not looked at", len(all)-maxUnlinked, len(all)))
		all = all[:maxUnlinked]
	}
	// One that several hold is one, and the first one's.
	slices.SortStableFunc(all, func(a, b bpf.UnlinkedFile) int {
		return cmp.Or(cmp.Compare(a.Pid, b.Pid), cmp.Compare(a.FD, b.FD))
	})
	table, _ := d.mounts()
	mounts := mountPoints(table)
	type file struct {
		device string
		ino    uint64
	}
	type row struct {
		*pb.NodeUnlinkedFile
		on   *pb.NodeDiskReading
		last uint32
		mine bool
	}
	rows := map[file]*row{}
	var order []*row
	lost := 0
	for _, u := range all {
		f, err := d.fd(u.Tid, u.FD)
		if err != nil || !f.deleted || f.bytes == 0 {
			continue // closed since, or it takes nothing
		}
		k := file{f.device, f.ino}
		r := rows[k]
		if r == nil {
			r = &row{}
			rows[k] = r
			at, ok := holding(f, mounts)
			if !ok {
				lost++
				continue
			}
			r.NodeUnlinkedFile = &pb.NodeUnlinkedFile{Owner: o.of(u.Cgroup), Process: &pb.NodeProcess{Pid: u.Pid}, Path: utf8(f.path), Bytes: f.bytes}
			r.on = &pb.NodeDiskReading{Device: name(at)}
			order = append(order, r)
		}
		if r.NodeUnlinkedFile == nil {
			continue
		}
		if r.last != u.Pid {
			r.Processes, r.last = r.Processes+1, u.Pid
		}
		r.mine = r.mine || mine == nil || mine(o.of(u.Cgroup))
	}
	if lost > 0 {
		out.Gaps = append(out.Gaps, fmt.Sprintf("%d deleted files are on filesystems that the machine's mount table does not have", lost))
	}
	slices.SortStableFunc(order, func(a, b *row) int { return cmp.Compare(b.Bytes, a.Bytes) })
	for _, r := range order {
		if !r.mine {
			continue
		}
		on := diskOf(out, r.on.Device, true)
		on.UnlinkedBytes += r.Bytes
		if len(on.Unlinked) >= top {
			on.OmittedUnlinked++
			continue
		}
		r.Process = processNow(int(r.Process.Pid))
		on.Unlinked = append(on.Unlinked, r.NodeUnlinkedFile)
	}
	slices.Sort(out.Gaps)
}

// holding is the device a deleted file takes room on. A file of an overlay is in its
// upper directory, which is somewhere on the machine.
func holding(f heldFile, machine []mountPoint) (device string, ok bool) {
	var overlay *mountPoint
	for _, table := range []func() []mountPoint{func() []mountPoint { return machine }, f.mounts} {
		if table == nil {
			continue
		}
		for _, m := range table() {
			if m.device != f.device {
				continue
			}
			if m.fs != "overlay" {
				return m.device, true
			}
			overlay = &m
		}
		if overlay != nil {
			break
		}
	}
	if overlay == nil {
		// Mounted nowhere in sight: a device says it all, and a number of no device nothing.
		if strings.HasPrefix(f.device, "0:") {
			return "", false
		}
		return f.device, true
	}
	upper := ""
	for o := range strings.SplitSeq(overlay.options, ",") {
		if dir, is := strings.CutPrefix(o, "upperdir="); is {
			upper = dir
		}
	}
	if !path.IsAbs(upper) {
		return "", false
	}
	best := -1
	for _, m := range machine {
		at := strings.TrimSuffix(m.point, "/")
		if rest, in := strings.CutPrefix(upper, at); in && (rest == "" || rest[0] == '/') && len(at) >= best { // the later is over the earlier
			device, best, ok = m.device, len(at), true
		}
	}
	return device, ok
}

func (d *diskLevels) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.unlinked != nil {
		_ = d.unlinked.Close()
		d.unlinked = nil
	}
}
