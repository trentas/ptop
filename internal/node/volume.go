package node

import (
	"fmt"
	"os"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The volumes the kubelet puts a new payload in (#245). The kernel says that
// something renamed a link ..data_tmp over a ..data, and under which directories.
// Whether they are a pod's volume is told here.

// volume is the volume a rename put a new payload in, and its pod. Nil for a
// rename that is not the kubelet's: another program can use the same names.
func (o *owners) volume(rec bpf.NodeRecord, by *pb.NodeOwner) (*pb.NodeConfigReplaced, *pb.NodeOwner) {
	if by.PodUid != "" {
		return nil, nil // the kubelet is in no pod, and a pod can have any directory it likes
	}
	its := true
	uid, kind, name, ok := collector.ConfigVolumeOf(rec.Path)
	if !ok && rec.Path == "/" {
		// A Secret is a tmpfs, whose root has no name.
		var tables [][]byte
		tables, its = o.mounts(rec.PID)
		uid, kind, name, ok = collector.ConfigVolumeOn(rec.Device.String(), tables...)
	}
	switch {
	case ok:
		return &pb.NodeConfigReplaced{Volume: utf8(name), Kind: pb.ConfigKind(kind)}, o.pod(uid)
	case !its:
		return &pb.NodeConfigReplaced{}, &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED}
	}
	return nil, nil
}

// pod is a pod's own owner, by its uid. Its volumes are there before its first
// cgroup is, and after its last.
func (o *owners) pod(uid string) *pb.NodeOwner {
	o.mu.Lock()
	defer o.mu.Unlock()
	w := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_POD, PodUid: uid}
	w.PodNamespace, w.PodName = o.podName(uid)
	if w.PodName != "" {
		return w
	}
	for _, c := range o.byID { // the log directory goes with the pod
		if c.owner.PodUid == uid && c.owner.PodName != "" {
			return podOf(c.owner)
		}
	}
	return w
}

// mountTables are where a process has the machine's filesystems mounted, and then
// where the machine's first process and ptop do.
func mountTables(pid uint32) (tables [][]byte, its bool) {
	for _, p := range []string{fmt.Sprint(pid), "1", "self"} {
		b, err := os.ReadFile("/proc/" + p + "/mountinfo")
		if err != nil {
			continue
		}
		its = its || p == fmt.Sprint(pid)
		tables = append(tables, b)
	}
	return tables, its
}
