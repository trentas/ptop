package node

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

type fakeInotify struct {
	held []bpf.InotifyHeld
	err  error
}

func (f fakeInotify) Read() ([]bpf.InotifyHeld, error) { return f.held, f.err }
func (fakeInotify) Close() error                       { return nil }

func TestInotifyLimits(t *testing.T) {
	r, ids := limitNode(t, nil)
	root := bpf.InotifyLevel{Namespace: initUserNamespace, UID: 0, Instances: 9, Watches: 70, MostInstances: 10, MostWatches: 100}
	own := bpf.InotifyLevel{Namespace: 77, UID: 0, Instances: 1, Watches: 20, MostInstances: 5, MostWatches: math.MaxInt32}
	other := bpf.InotifyLevel{Namespace: initUserNamespace, UID: 1000, Instances: 1, Watches: 3, MostInstances: 10, MostWatches: 100}
	at := func(instance, cgroup uint64, tid, fd uint32, levels ...bpf.InotifyLevel) bpf.InotifyHeld {
		h := bpf.InotifyHeld{Instance: instance, Cgroup: cgroup, Tid: tid, FD: fd}
		copy(h.Levels[:], levels)
		return h
	}
	fake := &fakeInotify{held: []bpf.InotifyHeld{
		at(2, ids["container"], 11, 3, own, root),
		at(1, ids["service"], 20, 4, root),
		at(2, ids["container"], 10, 3, own, root), // the same one, after a fork
		at(3, ids["service"], 20, 5, other),
	}}
	r.limits.openInotify = func() (inotifyReader, error) { return fake, nil }
	r.limits.watches = r.limits.countWatches
	for name, n := range map[string]int{"10/fdinfo/3": 20, "20/fdinfo/4": 50, "20/fdinfo/5": 3} {
		path := filepath.Join(r.limits.proc, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, "pos:\t0\nflags:\t02000000\n"+strings.Repeat("inotify wd:1 ino:2 sdev:3 mask:4 \n", n), path)
	}
	say := func(l *pb.NodeLimitReading) string {
		var out []string
		for _, row := range l.Rows {
			s := fmt.Sprintf("%d:%d %d/%d %s", row.UserNamespace, row.GetUid(), row.GetLevel(), row.GetCeiling(), row.CeilingFrom)
			for _, c := range row.Consumers {
				s += fmt.Sprintf(" %s=%d", cmpOr(c.Owner.PodUid, c.Owner.CgroupPath), c.Count)
			}
			out = append(out, s)
		}
		return strings.Join(out, "; ")
	}
	ask := func(res pb.NodeLimitResource, pods ...string) *pb.NodeLimitReading {
		t.Helper()
		req := of(res)
		req.PodUids = pods
		return readLimit(t, r, req)
	}
	const svc = "/system.slice/a.service"
	check := func(name string, l *pb.NodeLimitReading, want string) {
		t.Helper()
		if got := say(l); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	first := fmt.Sprint(uint32(initUserNamespace))
	const inst, wat = " fs.inotify.max_user_instances ", " fs.inotify.max_user_watches "
	check("instances", ask(inotifyInstances), first+":0 9/10"+inst+svc+"=1 "+podUID+"=1; 77:0 1/5 user.max_inotify_instances "+podUID+"=1; "+first+":1000 1/10"+inst+svc+"=1")
	l := ask(inotifyWatches)
	check("watches", l, first+":0 70/100"+wat+svc+"=50 "+podUID+"=20; "+first+":1000 3/100"+wat+svc+"=3")
	if l.Unlimited != 1 || len(l.Gaps) != 0 {
		t.Errorf("%d unlimited, gaps %q", l.Unlimited, l.Gaps)
	}
	check("of a pod", ask(inotifyWatches, podUID), first+":0 70/100"+wat+svc+"=50 "+podUID+"=20")

	r.limits.watches = func(uint32, uint32) (uint64, error) { return 0, syscall.EACCES }
	if l = ask(inotifyWatches); l.Rows[0].GetLevel() != 70 || len(l.Rows[0].Consumers) != 0 || len(l.Gaps) != 1 {
		t.Errorf("watches nobody counts: %v", l)
	}
	fake.err = syscall.EPERM
	if l = ask(inotifyInstances); len(l.Rows) != 0 || len(l.Gaps) != 1 || !strings.HasPrefix(l.Gaps[0], "EPERM") {
		t.Errorf("no eBPF: %v", l)
	}
}
