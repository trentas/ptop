package node

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestDiskPlaces(t *testing.T) {
	pod := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_POD, PodUid: podUID, ContainerId: cid}
	unresolved := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED}
	const other = "99999999-3333-4444-8555-666677778888"
	kubelet := "/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~"
	for _, c := range []struct {
		dir  string
		who  *pb.NodeOwner
		want string // place volume container, and the owner when it is another
	}{
		{kubelet + "empty-dir/cache/a/b", pod, "EMPTYDIR cache "},
		{"/data/k" + kubelet + "empty-dir/cache", pod, "EMPTYDIR cache "}, // --root-dir
		{kubelet + "csi/pvc-9/mount", pod, "PERSISTENT_VOLUME pvc-9 "},
		{kubelet + "configmap/app", machine, "NODE_OTHER  "},
		{"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/fs/tmp", pod, "CONTAINER_LAYER  "},
		{"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/4/fs/tmp", machine, "IMAGE_LAYERS  "},
		{"/var/lib/containerd/io.containerd.content.v1.content/ingest/1", machine, "IMAGE_LAYERS  "},
		{"/var/lib/docker/overlay2/abc/diff/tmp", pod, "CONTAINER_LAYER  "},
		{"/var/lib/containers/storage/overlay/abc/diff", machine, "IMAGE_LAYERS  "},
		{"/srv/overlay2/x", pod, "HOSTPATH  "},
		{"/var/log/pods/web_shop-1_" + other + "/app", machine, "CONTAINER_LOGS  app pod " + other + " web/shop-1"},
		{"/var/log/pods/web_shop-1_" + other + "/app", pod, "HOSTPATH  "}, // a pod that mounts the logs of the others
		{"/var/lib/docker/containers/" + strings.Repeat("ab", 32), machine, "CONTAINER_LOGS   container " + strings.Repeat("ab", 32)},
		{"/srv/data", pod, "HOSTPATH  "},
		{"/srv/data", machine, "NODE_OTHER  "},
		{"/srv/data", unresolved, "UNSPECIFIED  "},
	} {
		o, _ := testOwners(t)
		place, volume, container, owner := o.diskPlace(c.dir, c.who)
		got := fmt.Sprintf("%s %s %s", strings.TrimPrefix(place.String(), "NODE_DISK_PLACE_"), volume, container)
		if owner != c.who {
			if owner.PodUid != "" {
				got += " pod " + owner.PodUid + " " + owner.PodNamespace + "/" + owner.PodName
			} else {
				got += " container " + owner.ContainerId
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.dir, got, c.want)
		}
	}
}

func TestADirectoryIsWhereItsFilesystemIsMounted(t *testing.T) {
	const claim = "/var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~csi/pvc-9/mount"
	mounts := mountPoints([]byte("30 1 8:2 /@home /home rw - btrfs /dev/a rw\n" +
		"29 1 8:2 /@ / rw - btrfs /dev/a rw\n" +
		"31 1 8:2 /@/srv/x /mnt/a\\040copy rw - btrfs /dev/a rw\n" +
		"40 1 8:16 / /var/lib/kubelet/plugins/csi/globalmount rw - ext4 /dev/b rw\n" +
		"41 1 8:16 / " + claim + " rw - ext4 /dev/b rw\n" +
		"bad line\n"))
	for _, c := range []struct{ device, dir, want string }{
		{"8:2", "/@/etc", "/etc"},
		{"8:2", "/@home/a", "/home/a"},
		{"8:2", "/@homework", ""}, // a subvolume mounted nowhere
		{"8:2", "/@/srv/x/y", "/srv/x/y"},
		{"8:16", "/db", claim + "/db"},
		{"8:16", "/", claim},
		{"8:32", "/db", ""},
	} {
		_, on, ok := placeOf(mounts, c.device, c.dir)
		if on != c.want || ok != (c.want != "") {
			t.Errorf("%s %s: %q %v, want %q", c.device, c.dir, on, ok, c.want)
		}
	}
	if len(mounts) != 5 || mounts[2].point != "/mnt/a copy" {
		t.Errorf("%+v", mounts)
	}
}

// diskRecorder is one on a machine of one disk, whose rows are planted in the interval
// that goes on.
func diskRecorder(t *testing.T) (*Recorder, func(...bpf.NodeDiskWrite)) {
	r, f := testRecorder(t, Options{})
	r.owners.mounts = func(uint32) ([][]byte, bool) {
		return [][]byte{[]byte("29 1 8:2 / / rw - ext4 /dev/a rw\n")}, true
	}
	return r, func(rows ...bpf.NodeDiskWrite) {
		now := sinceBoot()
		for i := range rows {
			w := &rows[i]
			w.Interval = now.Truncate(aggEvery)
			w.Device, w.First, w.Last = 8<<20|2, now, now
		}
		f.mu.Lock()
		f.writes = append(f.writes, rows...)
		f.mu.Unlock()
	}
}

func readDisks(t *testing.T, r *Recorder, req *pb.ReadDisksRequest) *pb.ReadDisksResponse {
	t.Helper()
	out, err := r.ReadDisks(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDiskWritesAddUp(t *testing.T) {
	r, plant := diskRecorder(t)
	began := timestamppb.Now()
	// Two files of a place, and one of them again in other rows.
	plant(
		bpf.NodeDiskWrite{CgroupID: 1, Place: "/srv", File: "/srv/a", Bytes: 5 << 20},
		bpf.NodeDiskWrite{CgroupID: 1, Place: "/srv", File: "/srv/b", Bytes: 1 << 20, Sampled: 1 << 19},
		bpf.NodeDiskWrite{CgroupID: 1, Place: "/opt", Bytes: 2 << 20},
		bpf.NodeDiskWrite{CgroupID: 1, Blocks: true, Bytes: 1 << 12},
	)
	plant(bpf.NodeDiskWrite{CgroupID: 1, Place: "/srv", File: "/srv/a", Bytes: 3 << 20})
	out := readDisks(t, r, &pb.ReadDisksRequest{})
	if len(out.Filesystems) != 1 {
		t.Fatalf("%v", out)
	}
	d := out.Filesystems[0]
	if d.Mount != "/" || d.Filesystem != "ext4" || d.Bytes != 11<<20+1<<12 || d.EstimatedBytes != 1<<19 || len(d.Writers) != 2 {
		t.Fatalf("%v", d)
	}
	w := d.Writers[0].Write
	if w.Bytes != 11<<20 || w.Directory != "/srv" || w.DirectoryBytes != 9<<20 ||
		len(w.Files) != 2 || w.Files[0].Path != "/srv/a" || w.Files[0].Bytes != 8<<20 {
		t.Errorf("%v", w)
	}
	if d.Writers[1].Write.Place != blocks {
		t.Errorf("%v", d.Writers[1])
	}
	out = readDisks(t, r, &pb.ReadDisksRequest{Top: 1})
	if d := out.Filesystems[0]; len(d.Writers) != 1 || d.OmittedWriters != 1 || d.OmittedBytes != 1<<12 || d.Bytes != 11<<20+1<<12 {
		t.Errorf("the most alone: %v", d)
	}
	if out = readDisks(t, r, &pb.ReadDisksRequest{PodUids: []string{podUID}}); len(out.Filesystems) != 0 {
		t.Errorf("a pod that wrote nothing: %v", out)
	}
	// Not from now: an interval may have ended since the rows were planted.
	if out = readDisks(t, r, &pb.ReadDisksRequest{From: began}); len(out.Filesystems) != 1 {
		t.Errorf("the interval that the window begins in is not whole: %v", out)
	}
	if _, err := r.Summarize(context.Background(), &pb.SummarizeRequest{}); err != nil {
		t.Error(err)
	}
	if CheckSummary(&pb.SummarizeRequest{Classes: []pb.NodeEventClass{disks}}) == nil {
		t.Error("a summary of the disk writes was taken")
	}
}

func TestAnIntervalOfManyWritersIsCut(t *testing.T) {
	r, plant := diskRecorder(t)
	var rows []bpf.NodeDiskWrite
	const n = maxDiskRows + 70
	for i := range n {
		rows = append(rows, bpf.NodeDiskWrite{CgroupID: uint64(100 + i), Place: "/srv", Bytes: uint64(i+1) << 12})
	}
	plant(rows...)
	d := readDisks(t, r, &pb.ReadDisksRequest{Top: maxWriters}).Filesystems[0]
	if d.Bytes != n*(n+1)/2<<12 || len(d.Writers) != maxWriters || d.OmittedWriters != n-maxWriters ||
		d.Writers[0].Write.Bytes != n<<12 {
		t.Errorf("%d bytes, %d writers, %d omitted of %d bytes", d.Bytes, len(d.Writers), d.OmittedWriters, d.OmittedBytes)
	}
}

func TestDisksOffAreNotAnEmptyAnswer(t *testing.T) {
	r, _ := testRecorder(t, Options{Watch: bpf.NodeOptions{Core: true}})
	out := readDisks(t, r, &pb.ReadDisksRequest{})
	if out.Absence != pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED {
		t.Errorf("%v", out)
	}
	if CheckDisks(&pb.ReadDisksRequest{Top: maxWriters + 1}) == nil {
		t.Error("a top of 101 was taken")
	}
}
