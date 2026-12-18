package collector

import (
	"os"
	"path/filepath"
	"testing"
)

// plant writes a cgroup's files under root.
func plant(t *testing.T, root, cg string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(root, cg)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func oomEvents(n string) string { return "low 0\nhigh 0\nmax 3\noom " + n + "\noom_kill 0\n" }

// Whose limit was reached is the cgroup whose own oom counter rose (#241).
func TestOOMJudge(t *testing.T) {
	const pod, ctr = "/kubepods/pod1", "/kubepods/pod1/ctr"
	setup := func(t *testing.T) string {
		root := t.TempDir()
		plant(t, root, "/kubepods", map[string]string{"memory.events.local": oomEvents("0")})
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents("2"), "memory.max": "max\n"})
		plant(t, root, ctr, map[string]string{
			"memory.events.local": oomEvents("5"), "memory.max": "67108864\n",
			"memory.stat": "anon 60000000\nfile 4000000\nshmem 1000000\n", "memory.oom.group": "0\n",
		})
		return root
	}

	t.Run("the container's limit", func(t *testing.T) {
		root := setup(t)
		j := newOOMJudge(root)
		j.baseline(ctr)
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("6")})
		k := j.judge(ctr)
		if k.Scope != OOMScopeCgroup || k.LimitCgroup != ctr || k.LimitBytes != 64<<20 || k.GroupKill {
			t.Errorf("%+v", k)
		}
		if k.Cgroup == nil || k.Cgroup.AnonBytes != 60000000 || k.Cgroup.ShmemBytes != 1000000 {
			t.Errorf("cgroup memory %+v", k.Cgroup)
		}
		// The reading is the next baseline: nothing rose since.
		if k := j.judge(ctr); k.Scope != OOMScopeGlobal {
			t.Errorf("a second kill with no counter risen: %q", k.Scope)
		}
	})

	t.Run("the pod's limit, with oom.group below it", func(t *testing.T) {
		root := setup(t)
		j := newOOMJudge(root)
		j.baseline(ctr)
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents("3")})
		plant(t, root, ctr, map[string]string{"memory.oom.group": "1\n"})
		k := j.judge(ctr)
		if k.Scope != OOMScopeAncestor || k.LimitCgroup != pod || k.LimitBytes != 0 || !k.GroupKill {
			t.Errorf("%+v", k)
		}
	})

	t.Run("no limit reached", func(t *testing.T) {
		root := setup(t)
		j := newOOMJudge(root)
		j.baseline(ctr)
		k := j.judge(ctr)
		if k.Scope != OOMScopeGlobal || k.LimitCgroup != "" || k.Cgroup == nil || k.Cgroup.Cgroup != ctr {
			t.Errorf("%+v", k)
		}
	})

	t.Run("a cgroup never read before", func(t *testing.T) {
		root := setup(t)
		j := newOOMJudge(root)
		if k := j.judge(ctr); k.Scope != OOMScopeUnknown {
			t.Errorf("judged %q with no baseline", k.Scope)
		}
	})

	t.Run("no memory controller anywhere", func(t *testing.T) {
		root := t.TempDir()
		plant(t, root, "/a/b", map[string]string{"cgroup.procs": ""})
		j := newOOMJudge(root)
		j.baseline("/a/b")
		if k := j.judge("/a/b"); k.Scope != OOMScopeGlobal || k.Cgroup != nil {
			t.Errorf("%+v", k)
		}
	})
}

func TestCgroupChain(t *testing.T) {
	got := cgroupChain("/a/b/c")
	if len(got) != 3 || got[0] != "/a/b/c" || got[2] != "/a" {
		t.Errorf("%q", got)
	}
	if got := cgroupChain("/"); len(got) != 0 {
		t.Errorf("root: %q", got)
	}
}
