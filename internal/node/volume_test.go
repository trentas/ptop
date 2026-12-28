package node

import (
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestAReplacedVolumeIsItsPods(t *testing.T) {
	r, f := testRecorder(t, Options{})
	plantPod(f)
	const kubelet, other = 21, 22
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: kubelet, Path: "/system.slice/kubelet.service"}
	f.recs <- bpf.NodeRecord{Kind: bpf.NodeMkdir, CgroupID: other, Path: "/kubepods/pod99999999-3333-4444-8555-666677778888/" + cid}
	const table = "36 1 0:40 / /var/lib/kubelet/pods/" + podUID + "/volumes/kubernetes.io~secret/tls rw - tmpfs tmpfs rw\n" +
		"37 1 0:41 / /run/lock rw - tmpfs tmpfs rw\n" +
		"38 1 0:40 / /run/a\\040copy rw - tmpfs tmpfs rw\n"
	its := true
	r.owners.mounts = func(pid uint32) ([][]byte, bool) {
		if pid != 4 {
			t.Errorf("the table of process %d, want the kubelet's", pid)
		}
		return [][]byte{[]byte(table)}, its
	}
	const dir = "/pods/" + podUID + "/volumes/kubernetes.io~"
	only := []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED}
	from := timestamppb.Now()
	for _, c := range []struct {
		name, path string
		device     bpf.NodeDevice
		by         uint64
		hidden     bool // the kubelet's table could not be read
		want       string
	}{
		{"a ConfigMap", dir + "configmap/app", 1, kubelet, false, "app CONFIG_KIND_CONFIGMAP " + podUID},
		{"a projected volume on a disk", dir + "projected/all", 1, kubelet, false, "all CONFIG_KIND_PROJECTED " + podUID},
		{"a Secret, a tmpfs", "/", 40, kubelet, false, "tls CONFIG_KIND_SECRET " + podUID},
		{"another tmpfs", "/", 41, kubelet, false, ""},
		{"a tmpfs mounted nowhere the kubelet sees", "/", 42, kubelet, false, ""},
		{"one that cannot be told", "/", 42, kubelet, true, " CONFIG_KIND_UNSPECIFIED "},
		{"an emptyDir", dir + "empty-dir/app", 1, kubelet, false, ""},
		{"a directory in a volume", "/volumes/kubernetes.io~configmap/app/sub", 1, kubelet, false, ""},
		{"any directory", "/srv/www", 1, kubelet, false, ""},
		{"a pod that has the kubelet's layout", dir + "configmap/app", 1, other, false, ""},
	} {
		its = !c.hidden
		rec := record(bpf.NodeConfigReplaced, c.by)
		rec.Path, rec.Device = c.path, c.device
		_, was := dump(t, r, &pb.DumpRequest{Kinds: only})
		f.recs <- rec
		_, evs := dump(t, r, &pb.DumpRequest{Kinds: only})
		got := ""
		if len(evs) > len(was) {
			ev := evs[len(evs)-1]
			x := ev.GetConfigReplaced()
			got = x.GetVolume() + " " + x.GetKind().String() + " " + ev.Owner.PodUid
			if ev.Process.GetPid() != 4 || ev.Owner.ContainerId != "" || ev.Owner.CgroupId != 0 {
				t.Errorf("%s: %v", c.name, ev)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// The one that could not be told may be the pod's too.
	s := summarize(t, r, &pb.SummarizeRequest{From: from, PodUids: []string{podUID}})
	if got := say(countOf(t, s.Workloads[0], only[0])); got != "UNRESOLVED >=3" {
		t.Errorf("the pod's count: %s", got)
	}
}
