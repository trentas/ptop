package node

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	cid    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	podUID = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
	static = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
)

func mkdir(t *testing.T, parts ...string) (id uint64) {
	t.Helper()
	dir := filepath.Join(parts...)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	id, err := inode(dir)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testOwners(t *testing.T) (*owners, *time.Time) {
	now := time.Unix(1_700_000_000, 0)
	return &owners{
		root: t.TempDir(), pods: t.TempDir(), byID: map[uint64]*cgroup{}, missing: map[uint64]bool{},
		now: func() time.Time { return now },
	}, &now
}

func TestOwnerIsWhatItsCgroupSays(t *testing.T) {
	o, _ := testOwners(t)
	mkdir(t, o.pods, "shop_api-0_"+podUID)
	mkdir(t, o.pods, "kube-system_etcd-cp_"+static)
	for _, c := range []struct {
		name, path string
		want       pb.NodeAttribution
		runtime    string
		cid, uid   string
		pod        string
	}{
		{"systemd driver", "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1b4e28ba_2fa1_11d2_883f_0016d3cca427.slice/cri-containerd-" + cid + ".scope",
			pb.NodeAttribution_NODE_ATTRIBUTION_POD, "containerd", cid, podUID, "shop/api-0"},
		{"cgroupfs driver", "/kubepods/burstable/pod" + podUID + "/" + cid,
			pb.NodeAttribution_NODE_ATTRIBUTION_POD, "", cid, podUID, "shop/api-0"},
		{"a pod's own cgroup", "/kubepods/burstable/pod" + podUID,
			pb.NodeAttribution_NODE_ATTRIBUTION_POD, "", "", podUID, "shop/api-0"},
		{"static pod", "/kubepods/burstable/pod" + static + "/" + cid,
			pb.NodeAttribution_NODE_ATTRIBUTION_POD, "", cid, static, "kube-system/etcd-cp"},
		{"a pod the kubelet has not named", "/kubepods/pod2" + podUID[1:] + "/" + cid,
			pb.NodeAttribution_NODE_ATTRIBUTION_POD, "", cid, "2" + podUID[1:], "/"},
		{"docker", "/system.slice/docker-" + cid + ".scope",
			pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER, "docker", cid, "", "/"},
		{"a runtime's own service", "/system.slice/containerd.service",
			pb.NodeAttribution_NODE_ATTRIBUTION_HOST, "", "", "", "/"},
		{"the root", "/", pb.NodeAttribution_NODE_ATTRIBUTION_HOST, "", "", "", "/"},
	} {
		w := o.describe(1, c.path)
		if w.Attribution != c.want || w.ContainerId != c.cid || w.PodUid != c.uid || w.PodNamespace+"/"+w.PodName != c.pod ||
			c.runtime != "" && w.Runtime != c.runtime {
			t.Errorf("%s: %v", c.name, w)
		}
	}
}

// On a cgroup v1 host the unified id is some system cgroup's for every
// container, and calling its events the host's would be a wrong answer.
func TestOwnerOnCgroupV1IsUnresolvedNotHost(t *testing.T) {
	const v1 = "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t3\t80\t1\nmemory\t5\t120\t1\npids\t0\t1\t1\n"
	const v2 = "#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t0\t80\t1\nmemory\t0\t120\t1\npids\t0\t1\t1\n"
	if !usesCgroupV1(v1) || usesCgroupV1(v2) {
		t.Errorf("v1 read as %v, v2 as %v", usesCgroupV1(v1), usesCgroupV1(v2))
	}
	o, _ := testOwners(t)
	o.v1 = true
	if w := o.describe(1, "/system.slice"); w.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED {
		t.Errorf("a host path under v1: %v", w.Attribution)
	}
	if w := o.describe(1, "/docker/"+cid); w.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER {
		t.Errorf("a container's path under v1: %v", w.Attribution)
	}
}

func TestOwnersAreFoundByTheWalkAndByTheirCreation(t *testing.T) {
	o, now := testOwners(t)
	old := mkdir(t, o.root, "system.slice", "docker-"+cid+".scope")
	o.walk()
	if w := o.of(old); w.ContainerId != cid || w.CgroupPath != "/system.slice/docker-"+cid+".scope" {
		t.Errorf("older than the recorder: %v", w)
	}

	// Gone before any walk could see it: only its creation names it.
	o.learn(1<<40, "/docker/"+cid)
	if w := o.of(1 << 40); w.ContainerId != cid {
		t.Errorf("learned from its creation: %v", w)
	}

	// No record and no directory: said to be unresolved, with its id, and
	// walked for once.
	*now = now.Add(2 * walkEvery)
	if w := o.of(1 << 41); w.Attribution != pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED || w.CgroupId != 1<<41 {
		t.Errorf("unknown: %v", w)
	}
	at := o.walkAt
	*now = now.Add(2 * walkEvery)
	if o.of(1 << 41); o.walkAt != at {
		t.Error("an id a walk did not find was walked for again")
	}

	// One whose creation was lost is found by the next walk.
	late := mkdir(t, o.root, "late.service")
	if w := o.of(late); w.CgroupPath != "/late.service" {
		t.Errorf("creation lost: %v", w)
	}
}

// A removed cgroup's last records are read after it is gone, and its id stays
// known for them. Past the grace it is forgotten.
func TestRemovedCgroupsAreKeptForAGraceAndThenForgotten(t *testing.T) {
	o, now := testOwners(t)
	id := mkdir(t, o.root, "docker-"+cid+".scope")
	o.walk()
	if err := os.Remove(filepath.Join(o.root, "docker-"+cid+".scope")); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(ownerGrace / 2)
	o.walk()
	if w := o.of(id); w.ContainerId != cid {
		t.Errorf("within the grace: %v", w)
	}
	*now = now.Add(2 * ownerGrace)
	o.walk()
	if o.byID[id] != nil {
		t.Error("past the grace it is still held")
	}
}

// The kubelet makes a pod's log directory after its sandbox's cgroup.
func TestPodNameIsReadOnceTheKubeletWritesIt(t *testing.T) {
	o, now := testOwners(t)
	o.learn(5, "/kubepods/pod"+podUID)
	if w := o.of(5); w.PodName != "" || w.PodUid != podUID {
		t.Fatalf("before: %v", w)
	}
	mkdir(t, o.pods, "shop_api-0_"+podUID)
	*now = now.Add(2 * podNameEvery)
	if w := o.of(5); w.PodName != "api-0" || w.PodNamespace != "shop" {
		t.Errorf("after: %v", w)
	}
}
