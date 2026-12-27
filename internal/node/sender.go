package node

import (
	"slices"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// runtimeNames are the command names of the container runtimes' programs that
// signal a container's processes, as the kernel cuts them (15 bytes). Each was
// seen on a real one. A change moves runtimeNamesVersion.
var runtimeNames = []string{
	"runc",            // containerd, Docker, CRI-O
	"crun",            // CRI-O, Podman
	"conmon",          // CRI-O, Podman
	"containerd-shim", // containerd-shim-runc-v2
}

const runtimeNamesVersion = 1

// senderClass is what the process that sent a signal is to the one that got it.
// Anything can call itself runc: a runtime is so by its name and by running in
// no container.
func senderClass(comm string, sender, receiver *pb.NodeOwner) pb.NodeSenderClass {
	switch sender.GetAttribution() {
	case pb.NodeAttribution_NODE_ATTRIBUTION_POD, pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER:
		if receiver.GetAttribution() == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
			return pb.NodeSenderClass_NODE_SENDER_CLASS_UNSPECIFIED
		}
		if sender.PodUid != receiver.PodUid || sender.PodUid == "" && sender.ContainerId != receiver.ContainerId {
			return pb.NodeSenderClass_NODE_SENDER_CLASS_OTHER_WORKLOAD
		}
		return pb.NodeSenderClass_NODE_SENDER_CLASS_SAME_POD
	case pb.NodeAttribution_NODE_ATTRIBUTION_HOST:
		if slices.Contains(runtimeNames, comm) {
			return pb.NodeSenderClass_NODE_SENDER_CLASS_RUNTIME
		}
		return pb.NodeSenderClass_NODE_SENDER_CLASS_HOST
	}
	return pb.NodeSenderClass_NODE_SENDER_CLASS_UNSPECIFIED
}
