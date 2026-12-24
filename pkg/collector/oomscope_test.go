package collector

import (
	"fmt"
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

// testJudge is a judge whose clock moves on at every look.
func testJudge(root string) *oomJudge {
	var t uint64
	return newOOMJudge(root, func() uint64 { t++; return t })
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
		j := testJudge(root)
		j.baseline(ctr)
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("6")})
		k := j.judge(ctr, true, j.now())
		if k.Scope != OOMScopeCgroup || k.LimitCgroup != ctr || k.LimitBytes != 64<<20 || k.GroupKill {
			t.Errorf("%+v", k)
		}
		if k.Cgroup == nil || k.Cgroup.AnonBytes != 60000000 || k.Cgroup.ShmemBytes != 1000000 {
			t.Errorf("cgroup memory %+v", k.Cgroup)
		}
		// The reading is the next baseline: nothing rose since.
		if k := j.judge(ctr, true, j.now()); k.Scope != OOMScopeGlobal {
			t.Errorf("a second kill with no counter risen: %q", k.Scope)
		}
	})

	t.Run("the pod's limit, with oom.group below it", func(t *testing.T) {
		root := setup(t)
		j := testJudge(root)
		j.baseline(ctr)
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents("3")})
		plant(t, root, ctr, map[string]string{"memory.oom.group": "1\n"})
		k := j.judge(ctr, true, j.now())
		if k.Scope != OOMScopeAncestor || k.LimitCgroup != pod || k.LimitBytes != 0 || !k.GroupKill {
			t.Errorf("%+v", k)
		}
	})

	t.Run("no limit reached", func(t *testing.T) {
		root := setup(t)
		j := testJudge(root)
		j.baseline(ctr)
		k := j.judge(ctr, true, j.now())
		if k.Scope != OOMScopeGlobal || k.LimitCgroup != "" || k.Cgroup == nil || k.Cgroup.Cgroup != ctr {
			t.Errorf("%+v", k)
		}
	})

	t.Run("a cgroup never read before", func(t *testing.T) {
		root := setup(t)
		j := testJudge(root)
		if k := j.judge(ctr, true, j.now()); k.Scope != OOMScopeUnknown {
			t.Errorf("judged %q with no baseline", k.Scope)
		}
	})

	t.Run("no memory controller anywhere", func(t *testing.T) {
		root := t.TempDir()
		plant(t, root, "/a/b", map[string]string{"cgroup.procs": ""})
		j := testJudge(root)
		j.baseline("/a/b")
		if k := j.judge("/a/b", true, j.now()); k.Scope != OOMScopeGlobal || k.Cgroup != nil {
			t.Errorf("%+v", k)
		}
	})
}

// Global is a verdict from absence: it needs every counter of the victim's
// chain read before the kill, and the chain read first-hand (#265).
func TestOOMJudgeNeverGlobalWithoutTheEvidence(t *testing.T) {
	const pod, ctr = "/kubepods/pod1", "/kubepods/pod1/ctr"
	setup := func(t *testing.T, ctrOOM, podOOM string) string {
		root := t.TempDir()
		plant(t, root, "/kubepods", map[string]string{"memory.events.local": oomEvents("0")})
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents(podOOM), "memory.max": "max\n"})
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents(ctrOOM), "memory.max": "67108864\n"})
		return root
	}
	gone := func(int) (string, error) { return "", os.ErrNotExist }

	// The fork record of a fresh cgroup's first process, processed after that
	// process hit the limit: the first reading already holds the rise.
	t.Run("a late first reading that is not 0 does not vouch", func(t *testing.T) {
		root := setup(t, "1", "0")
		j := testJudge(root)
		killed := j.now()
		j.sawTask(42, ctr)
		if k := j.judge(ctr, true, killed); k.Scope != OOMScopeUnknown {
			t.Errorf("judged %q from a reading taken after the kill", k.Scope)
		}
		// That judge's reading is the next baseline, and vouches.
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("2")})
		if k := j.judge(ctr, true, j.now()); k.Scope != OOMScopeCgroup {
			t.Errorf("the next kill at the container's limit: %q", k.Scope)
		}
	})

	t.Run("a late first reading of 0 vouches", func(t *testing.T) {
		root := setup(t, "0", "0")
		j := testJudge(root)
		killed := j.now()
		j.sawTask(42, ctr)
		if k := j.judge(ctr, true, killed); k.Scope != OOMScopeGlobal {
			t.Errorf("no counter rose from 0: %q", k.Scope)
		}
	})

	t.Run("a late reading that is not 0 still shows a rise", func(t *testing.T) {
		root := setup(t, "5", "2")
		j := testJudge(root)
		j.sawTask(42, ctr)
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents("3")})
		if k := j.judge(ctr, true, j.now()); k.Scope != OOMScopeAncestor || k.LimitCgroup != pod {
			t.Errorf("%+v", k)
		}
	})

	// The victim reaped before the collector read its OOM record: no /proc
	// entry. The target's cgroup used to stand in.
	t.Run("a victim reaped before its record is read", func(t *testing.T) {
		root := setup(t, "0", "0")
		j := testJudge(root)
		j.sawTask(42, ctr)
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("1")})
		cg, firstHand, ok := j.victimCgroup(42, gone)
		if !ok || firstHand || cg != ctr {
			t.Fatalf("victimCgroup = %q %v %v", cg, firstHand, ok)
		}
		if k := j.judge(cg, firstHand, j.now()); k.Scope != OOMScopeCgroup || k.LimitCgroup != ctr || k.LimitBytes != 64<<20 {
			t.Errorf("%+v", k)
		}
		// With nothing risen, a remembered chain cannot clear one: the process
		// may have moved since.
		if k := j.judge(cg, firstHand, j.now()); k.Scope != OOMScopeUnknown {
			t.Errorf("a remembered chain with nothing risen: %q", k.Scope)
		}
	})

	t.Run("a live /proc entry wins over the remembered cgroup", func(t *testing.T) {
		j := testJudge(t.TempDir())
		j.sawTask(42, "/old")
		cg, firstHand, ok := j.victimCgroup(42, func(int) (string, error) { return ctr, nil })
		if cg != ctr || !firstHand || !ok {
			t.Errorf("victimCgroup = %q %v %v", cg, firstHand, ok)
		}
	})

	t.Run("a victim nobody saw, or forgotten at its exit", func(t *testing.T) {
		j := testJudge(t.TempDir())
		if _, _, ok := j.victimCgroup(42, gone); ok {
			t.Error("a pid never seen has a cgroup")
		}
		j.sawTask(43, ctr)
		j.forgetTask(43)
		if _, _, ok := j.victimCgroup(43, gone); ok {
			t.Error("a pid forgotten at its exit still has a cgroup")
		}
	})

	t.Run("a counter lower than its baseline is a new cgroup at the same path", func(t *testing.T) {
		root := setup(t, "4", "0")
		j := testJudge(root)
		j.baseline(ctr)
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("0")})
		if k := j.judge(ctr, true, j.now()); k.Scope != OOMScopeUnknown {
			t.Errorf("judged %q against another cgroup's count", k.Scope)
		}
	})
}

// Kills whose records are read after all of them: the first judgement's reading
// holds the others' rises.
func TestOOMJudgeKillsCloseTogether(t *testing.T) {
	const pod, ctr = "/kubepods/pod1", "/kubepods/pod1/ctr"
	setup := func(t *testing.T, group string) (string, *oomJudge) {
		root := t.TempDir()
		plant(t, root, "/kubepods", map[string]string{"memory.events.local": oomEvents("0")})
		plant(t, root, pod, map[string]string{"memory.events.local": oomEvents("2"), "memory.max": "max\n"})
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("5"), "memory.max": "67108864\n", "memory.oom.group": group})
		j := testJudge(root)
		j.baseline(ctr)
		return root, j
	}
	expect := func(t *testing.T, j *oomJudge, what string, ts uint64, want OOMScope) {
		t.Helper()
		if k := j.judge(ctr, true, ts); k.Scope != want {
			t.Errorf("%s: %q, want %q", what, k.Scope, want)
		}
	}

	t.Run("two OOMs, two kills", func(t *testing.T) {
		root, j := setup(t, "0\n")
		a, b, c := j.now(), j.now(), j.now()
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("7")})
		expect(t, j, "the first", a, OOMScopeCgroup)
		expect(t, j, "the second", b, OOMScopeCgroup)
		expect(t, j, "a third, which no OOM is left for", c, OOMScopeUnknown)
		expect(t, j, "one after the reading", j.now(), OOMScopeGlobal)
	})
	t.Run("one OOM, a whole cgroup killed", func(t *testing.T) {
		root, j := setup(t, "1\n")
		a, b, c := j.now(), j.now(), j.now()
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("6")})
		for i, ts := range []uint64{a, b, c} {
			expect(t, j, fmt.Sprintf("victim %d", i+1), ts, OOMScopeCgroup)
		}
		expect(t, j, "one after the reading", j.now(), OOMScopeGlobal)
	})
	t.Run("an OOM counted with no kill is not a later kill's", func(t *testing.T) {
		root, j := setup(t, "0\n")
		a := j.now()
		plant(t, root, ctr, map[string]string{"memory.events.local": oomEvents("9")})
		expect(t, j, "the kill", a, OOMScopeCgroup)
		expect(t, j, "one after the reading", j.now(), OOMScopeGlobal)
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
