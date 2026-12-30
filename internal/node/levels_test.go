package node

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const levelMounts = `20 1 8:1 / / rw - ext4 /dev/sda1 rw
21 20 8:1 /srv /mnt/srv rw - ext4 /dev/sda1 rw
22 20 8:2 / /data rw - xfs /dev/sdb1 rw
23 20 8:3 / /over rw - ext4 /dev/sdc1 rw
24 23 0:50 / /over rw - tmpfs tmpfs rw
25 20 0:51 / /var/lib/kubelet/pods/11111111-aaaa/volumes/kubernetes.io~empty-dir/ram rw - tmpfs tmpfs rw
26 20 0:52 / /var/lib/kubelet/pods/11111111-aaaa/volumes/kubernetes.io~secret/token rw - tmpfs tmpfs rw
27 20 0:53 / /nfs rw - nfs4 server:/x rw
28 20 0:54 /@ /pool rw - btrfs /dev/sdd rw
29 20 7:1 / /snap/core rw - squashfs /dev/loop1 ro
30 20 0:60 / /run/c1/rootfs rw - overlay overlay rw,lowerdir=/a,upperdir=/data/snap/7/fs,workdir=/data/snap/7/work
31 20 0:61 / /run/c2/rootfs rw - overlay overlay ro,lowerdir=/a:/b
32 20 8:4 / /var/lib/kubelet/plugins/csi/pvc-1/globalmount rw - ext4 /dev/sde rw
33 20 8:4 / /var/lib/kubelet/pods/11111111-aaaa/volumes/kubernetes.io~csi/pvc-1/mount rw - ext4 /dev/sde rw
`

func testLevels(statfs func(point, device string) (diskLevel, error)) *diskLevels {
	d := newDiskLevels(func() ([]byte, error) { return []byte(levelMounts), nil })
	d.statfs = statfs
	return d
}

func TestWhatIsFollowedAndByWhichMount(t *testing.T) {
	d := testLevels(func(point, device string) (diskLevel, error) {
		if point == "/over" {
			return diskLevel{}, errors.New("another is over it")
		}
		return diskLevel{total: 100, used: 40}, nil
	})
	d.take(time.Unix(100, 0), time.Second, time.Minute, false)
	var got []string
	for k, h := range d.was {
		got = append(got, fmt.Sprintf("%s %s %s%s taken %d %s", k.device, h.point, h.pod, h.volume, len(h.taken), h.why))
	}
	slices.Sort(got)
	want := []string{
		"0:51 /var/lib/kubelet/pods/11111111-aaaa/volumes/kubernetes.io~empty-dir/ram 11111111-aaaaram taken 1 ",
		"0:54 /pool  taken 1 ",
		"8:1 /  taken 1 ",
		"8:2 /data  taken 1 ",
		"8:3 /over  taken 0 no number",
		"8:4 /var/lib/kubelet/pods/11111111-aaaa/volumes/kubernetes.io~csi/pvc-1/mount  taken 1 ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLevelsOfAWindow(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(1000+s), 0) }
	used := uint64(0)
	d := testLevels(func(string, string) (diskLevel, error) { return diskLevel{total: 1000, used: used}, nil })
	// Every 10s, with an answer in between, which leaves nothing behind.
	for s := range 101 {
		used = uint64(s)
		d.take(at(s), 10*time.Second, 60*time.Second, false)
		if s == 95 {
			d.take(at(s), 10*time.Second, 60*time.Second, true)
		}
	}
	h := d.was[levelOf{"8:2", "xfs"}]
	if n, first := len(h.taken), h.taken[0].used; n != 8 || first != 30 {
		t.Errorf("%d kept, from %d: want the last minute's and one before", n, first)
	}
	for _, c := range []struct {
		from, to int
		want     string
	}{
		{60, 100, "100 60"},
		{65, 88, "80 60"},
		{62, 68, "60 none"}, // none was taken in it
		{0, 55, "50 30"},    // the first that is left
		{0, 20, "none none"},
		{105, 109, "100 none"},
		{115, 120, "none none"}, // not mounted any more
	} {
		level, before := h.between(at(c.from), at(c.to), 10*time.Second)
		say := func(l *pb.NodeDiskLevel) string {
			if l == nil {
				return "none"
			}
			return fmt.Sprint(l.UsedBytes)
		}
		if got := say(level) + " " + say(before); got != c.want {
			t.Errorf("%d to %d: %s, want %s", c.from, c.to, got, c.want)
		}
	}
}

func TestWhereADeletedFileIs(t *testing.T) {
	machine := mountPoints([]byte(levelMounts))
	private := func() []mountPoint {
		return mountPoints([]byte("9 1 0:70 / / rw - overlay overlay rw,upperdir=/mnt/up,workdir=/w\n"))
	}
	for device, want := range map[string]string{
		"8:1": "8:1", "0:54": "0:54", "0:60": "8:2", "0:61": "", "0:70": "8:1",
		"8:9": "8:9", "0:99": "", // mounted nowhere in sight
	} {
		if got, _ := holding(heldFile{device: device, mounts: private}, machine); got != want {
			t.Errorf("%s: on %q, want %q", device, got, want)
		}
	}
}

type fakeUnlinked []bpf.UnlinkedFile

func (f fakeUnlinked) Read() ([]bpf.UnlinkedFile, error) { return f, nil }
func (fakeUnlinked) Close() error                        { return nil }

func TestADeletedFileIsCountedOnce(t *testing.T) {
	d := testLevels(nil)
	d.openUnlinked = func() (unlinkedReader, error) {
		return fakeUnlinked{{Cgroup: 7, Pid: 1 << 30, Tid: 1 << 30, FD: 3}, {Cgroup: 7, Pid: 1<<30 + 1, Tid: 1<<30 + 1, FD: 3}, {Cgroup: 7, Pid: 1 << 30, FD: 4}, {Cgroup: 8, Pid: 1 << 30, FD: 5}, {Cgroup: 8, Pid: 1 << 30, FD: 6}}, nil
	}
	d.fd = func(_, fd uint32) (heldFile, error) {
		switch fd {
		case 3, 4: // one file, by three descriptors of two processes
			return heldFile{device: "8:2", ino: 9, bytes: 4096, path: "/a", deleted: true}, nil
		case 5:
			return heldFile{device: "8:2", ino: 10, bytes: 100, path: "/b", deleted: true}, nil
		}
		return heldFile{device: "8:2", ino: 11, bytes: 100}, nil // it has a name again
	}
	own, _ := newOwners()
	read := func(top int, mine func(*pb.NodeOwner) bool) string {
		out := &pb.ReadDisksResponse{}
		d.held(out, time.Unix(5, 0), top, func(s string) string { return s }, own, mine)
		var s string
		for _, on := range out.Filesystems {
			s += fmt.Sprintf("%s %d", on.Device, on.UnlinkedBytes)
			for _, u := range on.Unlinked {
				s += fmt.Sprintf(" %s by %d", u.Path, u.Processes)
			}
			s += fmt.Sprintf(" and %d", on.OmittedUnlinked)
		}
		return s + strings.Join(out.Gaps, "; ")
	}
	if got, want := read(10, nil), "8:2 4196 /a by 2 /b by 1 and 0"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if got, want := read(1, nil), "8:2 4196 /a by 2 and 1"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if got, want := read(10, func(o *pb.NodeOwner) bool { return o.CgroupId == 8 }), "8:2 100 /b by 1 and 0"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	d.unlinked, d.openUnlinked = nil, func() (unlinkedReader, error) { return nil, errors.New("no eBPF") }
	if got := read(10, nil); !strings.Contains(got, "deleted files") {
		t.Errorf("unread and not said: %q", got)
	}
}
