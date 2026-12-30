package node

import (
	"slices"
	"sync"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// fullDisks says where a write was refused (#240). The kernel tells the filesystem's
// device, and a row is read when its interval has ended: by then the container that
// failed can be gone, and its mounts with it. So the last tables read are kept.
type fullDisks struct {
	read func() ([]byte, error)

	mu     sync.Mutex
	tables [3][]mountPoint // the last first
}

// refresh reads the mount table, each interval.
func (f *fullDisks) refresh() {
	if f == nil {
		return
	}
	table, err := f.read()
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tables = [3][]mountPoint{mountPoints(table), f.tables[0], f.tables[1]}
}

// at finds a filesystem by its device's number: how it is mounted and, of an overlay,
// the filesystem its files are on.
func (f *fullDisks) at(device string) (m mountPoint, layer, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, table := range f.tables {
		m, ok = mountOf(table, device)
		if !ok {
			continue
		}
		if m.fs != "overlay" {
			return m, false, true
		}
		if on, found := holding(heldFile{device: device}, table); found {
			if disk, found := mountOf(table, on); found {
				return disk, true, true
			}
		}
		return m, true, true
	}
	return mountPoint{}, false, false
}

// mountOf is the mount to name a filesystem by: a volume's own, or else the one that
// has the most of it.
func mountOf(mounts []mountPoint, device string) (mountPoint, bool) {
	if m, _, ok := placeOf(mounts, device, "/"); ok {
		return m, true
	}
	i := slices.IndexFunc(mounts, func(m mountPoint) bool { return m.device == device })
	if i < 0 {
		return mountPoint{}, false
	}
	return mounts[i], true
}

func (f *fullDisks) wire(a bpf.NodeAggregate, named func(string) string) *pb.NodeWriteRefused {
	device := a.Refused.Device.String()
	m, layer, ok := f.at(device)
	if !ok { // it was mounted since the last look
		f.refresh()
		m, layer, ok = f.at(device)
	}
	out := &pb.NodeWriteRefused{
		ContainerLayer: layer || a.Refused.Layer, Call: pb.NodeRefusedCall(a.Refused.Call), Errno: collector.ErrnoName(int(a.Errno)), Comm: utf8(a.Refused.Comm),
	}
	if ok {
		device, out.Filesystem, out.Mount = m.device, m.fs, utf8(m.point)
		if v := podVolume.FindStringSubmatch(m.point); v != nil && m.root == "/" {
			out.Volume = utf8(v[4])
		}
	}
	out.Device = named(device)
	return out
}
