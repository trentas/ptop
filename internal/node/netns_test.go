package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// Whose a network namespace is comes from a process that was in it at the time, and
// never from one that came to have its number later.
func TestNetnsIsItsProcesses(t *testing.T) {
	o, _ := testOwners(t)
	type proc struct {
		ino     uint32
		started time.Duration
	}
	procs := map[int]proc{}
	clock, scans := 100*time.Second, 0
	o.sinceBoot = func() time.Duration { return clock }
	o.netnsOf = func(pid int) (uint32, time.Duration, error) {
		p, ok := procs[pid]
		if !ok {
			return 0, 0, errors.New("gone")
		}
		return p.ino, p.started, nil
	}
	o.machineNetns = 1
	in := func(path string, pids ...int) {
		mkdir(t, o.root, path)
		if err := os.WriteFile(filepath.Join(o.root, path, "cgroup.procs"), []byte(strings.Trim(fmt.Sprint(pids), "[]")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const pod = "/kubepods/burstable/pod" + podUID
	in(pod+"/"+cid, 10)
	in(pod+"/ff"+cid[2:]+"/below", 11)
	in("/docker/"+cid+"/init.scope", 20)
	in("/system.slice/a.service", 30)
	in("/system.slice/b.service", 31)
	procs[10], procs[11] = proc{2, 50 * time.Second}, proc{2, 40 * time.Second}
	procs[20] = proc{3, 60 * time.Second}
	procs[30], procs[31] = proc{2, time.Second}, proc{4, time.Second} // a host's process that entered the pod's
	o.walk()
	at := func(ino uint32, at time.Duration) string {
		was := o.netnsAt
		w := o.of(o.inNetns(ino, at))
		if o.netnsAt != was {
			scans++
		}
		switch {
		case w.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED:
			return "unresolved"
		case w.PodUid != "":
			return "pod " + w.PodUid + w.ContainerId
		case w.ContainerId != "":
			return "container " + w.CgroupPath
		}
		return "host " + w.CgroupPath
	}
	for _, c := range []struct {
		what string
		ino  uint32
		at   time.Duration
		want string
	}{
		{"the machine's", 1, 90 * time.Second, "host /"},
		{"a pod's, by its oldest process", 2, 45 * time.Second, "pod " + podUID},
		{"before any of its processes", 2, 30 * time.Second, "unresolved"},
		{"a container's", 3, 90 * time.Second, "container /docker/" + cid},
		{"a service's", 4, 90 * time.Second, "host /system.slice/b.service"},
		{"nobody's", 9, 90 * time.Second, "unresolved"},
	} {
		if got := at(c.ino, c.at); got != c.want {
			t.Errorf("%s: %s, want %s", c.what, got, c.want)
		}
	}
	if scans != 1 {
		t.Errorf("%d scans, want 1", scans)
	}

	// The pod goes, and a container gets the number.
	clock = 200 * time.Second
	delete(procs, 10)
	delete(procs, 11)
	delete(procs, 30)
	procs[20] = proc{2, 150 * time.Second}
	if got := at(2, 95*time.Second); got != "pod "+podUID {
		t.Errorf("while it was seen there: %s", got)
	}
	if got := at(2, 120*time.Second); got != "unresolved" {
		t.Errorf("after the pod was last seen, before the container: %s", got)
	}
	if got := at(2, 160*time.Second); got != "container /docker/"+cid {
		t.Errorf("the next one's: %s", got)
	}

	// Its pid is another process's, and the namespace too.
	clock = 260 * time.Second
	procs[20] = proc{2, 250 * time.Second}
	if got := at(2, 220*time.Second); got != "unresolved" {
		t.Errorf("a pid used again: %s", got)
	}

	// Two services that share one.
	clock = 300 * time.Second
	procs[30], procs[31] = proc{5, time.Second}, proc{5, time.Second}
	if got := at(5, 250*time.Second); got != "unresolved" {
		t.Errorf("two workloads': %s", got)
	}
}
