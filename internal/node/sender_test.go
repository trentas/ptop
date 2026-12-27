package node

import (
	"testing"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestSenderClass(t *testing.T) {
	pod := func(uid, container string) *pb.NodeOwner {
		return &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_POD, PodUid: uid, ContainerId: container}
	}
	container := func(id string) *pb.NodeOwner {
		return &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER, ContainerId: id}
	}
	host := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_HOST}
	lost := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED}
	for _, c := range []struct {
		name             string
		comm             string
		sender, receiver *pb.NodeOwner
		want             string
	}{
		{"a runtime", "runc", host, pod("a", "1"), "RUNTIME"},
		{"a shim, by the name the kernel keeps", "containerd-shim", host, pod("a", "1"), "RUNTIME"},
		{"a pod's own runc", "runc", pod("a", "1"), pod("a", "1"), "SAME_POD"},
		{"another pod's runc", "runc", pod("b", "2"), pod("a", "1"), "OTHER_WORKLOAD"},
		{"a sidecar", "sh", pod("a", "2"), pod("a", "1"), "SAME_POD"},
		{"a container's own", "sh", container("1"), container("1"), "SAME_POD"},
		{"another container", "sh", container("2"), container("1"), "OTHER_WORKLOAD"},
		{"a container, to a service", "sh", container("2"), host, "OTHER_WORKLOAD"},
		{"an administrator", "kill", host, pod("a", "1"), "HOST"},
		{"a cgroup nobody read", "runc", lost, pod("a", "1"), "UNSPECIFIED"},
		{"to a cgroup nobody read", "sh", pod("a", "1"), lost, "UNSPECIFIED"},
		{"from outside, to one", "kill", host, lost, "HOST"},
	} {
		if got := senderClass(c.comm, c.sender, c.receiver).String()[len("NODE_SENDER_CLASS_"):]; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	for _, n := range runtimeNames {
		if len(n) > 15 {
			t.Errorf("no command name is as long as %q", n)
		}
	}
}
