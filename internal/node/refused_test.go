package node

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

const fullPod = "/var/lib/kubelet/pods/0a1b2c3d-0240-4f10-8c4e-d00000000001/volumes/kubernetes.io~"

const fullMounts = `22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw
40 22 0:52 / /run/containerd/task/rootfs rw - overlay overlay rw,lowerdir=/var/lib/containerd/6/fs,upperdir=/var/lib/containerd/7/fs,workdir=/var/lib/containerd/7/work
41 22 0:60 / ` + fullPod + `empty-dir/memory rw - tmpfs tmpfs rw
42 22 8:16 / /var/lib/kubelet/plugins/kubernetes.io/csi/globalmount rw - ext4 /dev/sdb rw
43 22 8:16 / ` + fullPod + `csi/pvc-1/mount rw - ext4 /dev/sdb rw
`

func TestAFullDiskIsPlaced(t *testing.T) {
	table := fullMounts
	f := &fullDisks{read: func() ([]byte, error) { return []byte(table), nil }}
	f.refresh()
	wire := func(major, minor uint32, layer bool) *pb.NodeWriteRefused {
		a := bpf.NodeAggregate{Errno: 28}
		a.Refused = bpf.NodeRefusedWrite{Device: bpf.NodeDevice(major<<20 | minor), Call: bpf.NodeRefusedASync, Layer: layer, Comm: "app"}
		return f.wire(a, func(d string) string { return "<" + d + ">" })
	}
	is := func(what string, got, want *pb.NodeWriteRefused) {
		t.Helper()
		want.Call, want.Errno, want.Comm = pb.NodeRefusedCall_NODE_REFUSED_CALL_SYNC, "ENOSPC", "app"
		if !proto.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", what, got, want)
		}
	}
	layer := &pb.NodeWriteRefused{Device: "<259:2>", Filesystem: "ext4", Mount: "/", ContainerLayer: true}
	is("the machine's own", wire(259, 2, false), &pb.NodeWriteRefused{Device: "<259:2>", Filesystem: "ext4", Mount: "/"})
	is("a container's layer, by its overlay", wire(0, 52, false), proto.CloneOf(layer))
	is("a container's layer, handed down", wire(259, 2, true), proto.CloneOf(layer))
	is("a volume in memory", wire(0, 60, false), &pb.NodeWriteRefused{Device: "<0:60>", Filesystem: "tmpfs", Mount: fullPod + "empty-dir/memory", Volume: "memory"})
	is("a claim's volume, and not where its plugin has it", wire(8, 16, false), &pb.NodeWriteRefused{Device: "<8:16>", Filesystem: "ext4", Mount: fullPod + "csi/pvc-1/mount", Volume: "pvc-1"})
	is("one the machine does not have mounted", wire(0, 99, false), &pb.NodeWriteRefused{Device: "<0:99>"})

	// The container is gone, and its row is read after that. That look for 0:99 was one.
	table = "22 1 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n"
	f.refresh()
	is("a container that is gone", wire(0, 52, false), proto.CloneOf(layer))
	f.refresh()
	f.refresh()
	is("one gone for three looks", wire(0, 52, false), &pb.NodeWriteRefused{Device: "<0:52>"})
}
