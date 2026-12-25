//go:build linux && ebpf

package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── waitsmusl: lock owners under musl (#244) ───────────────────────────────

//go:embed testdata/waitsmusl.c
var waitsMuslSource []byte

// The waiters waitsmusl.c plants, each in a function of its own.
var muslWaiters = []string{"ec_wait", "nm_wait", "rc_wait", "rb_wait", "pi_wait",
	"stale_wait", "rw_wait", "cond_wait", "sem_waiter", "join_wait"}

// alpineMusl is the loader `make alpine-musl` puts beside the selftest.
func alpineMusl() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	p := filepath.Join(filepath.Dir(exe), "alpine-musl", "ld-musl-"+arch+".so.1")
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("no Alpine musl beside the selftest (make alpine-musl): %w", err)
	}
	return p, nil
}

// buildMusl compiles a C program against musl. A compiler that links
// libatomic into every program (GCC 15 and later) needs to be told not to:
// musl has no libatomic.
func buildMusl(dir, name string, source []byte) (string, error) {
	cc, err := exec.LookPath("musl-gcc")
	if err != nil {
		return "", errors.New("no musl-gcc on PATH (musl-tools, or the musl package)")
	}
	if err := os.WriteFile(filepath.Join(dir, name+".c"), source, 0o600); err != nil {
		return "", err
	}
	flags := []string{"-O1", "-g", "-fno-omit-frame-pointer", "-fno-optimize-sibling-calls"}
	bin, err := buildCWith(cc, dir, name, flags)
	if err != nil && strings.Contains(err.Error(), "atomic_asneeded") {
		bin, err = buildCWith(cc, dir, name, append(flags, "-fno-link-libatomic"))
	}
	return bin, err
}

// checkWaitsMusl runs waitsmusl.c under Alpine's musl. Alpine's aarch64 musl
// keeps frame records, so each wait's stack names its primitive, and a mutex
// that records an owner has it read from musl's layout. Its x86_64 musl keeps
// none, so a lock wait's stack names nothing: no flavor, and no owner read,
// never glibc's. A PI mutex is known from its futex op on both, and its word
// holds the owner.
func checkWaitsMusl(g *grader, _ int) {
	loader, err := alpineMusl()
	if err != nil {
		g.broken("waitsmusl", "Alpine's musl loader", err)
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-waitsmusl-")
	if err != nil {
		g.broken("waitsmusl", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildMusl(dir, "waitsmusl", waitsMuslSource)
	if err != nil {
		g.broken("waitsmusl", "building the planted program against musl", err)
		return
	}
	t, err := startWaitsTarget(loader, bin)
	if err != nil {
		g.broken("waitsmusl", "the planted program under Alpine's musl", err)
		return
	}
	defer t.stop()

	c := collector.NewWaitsEBPFCollector(nil)
	c.SetThreshold(waitsThreshold)
	c.SetListCap(64)
	gat, err := startGather(c, t.cmd.Process.Pid)
	if err != nil {
		g.broken("waitsmusl", "starting the waits collector", err)
		return
	}
	defer gat.stop()
	w, ok := waitsReading(gat, time.Now(), 5*time.Second, func(w collector.Waits) bool {
		x := indexWaits(w)
		for _, r := range muslWaiters {
			if _, in := x.blocked[t.one(r)]; !in {
				return false
			}
		}
		return true
	})
	x := indexWaits(w)
	var missing []string
	for _, r := range muslWaiters {
		if _, in := x.blocked[t.one(r)]; !in {
			missing = append(missing, r)
		}
	}
	g.check("waitsmusl", "every planted wait is listed as blocked", ok && len(missing) == 0,
		fmt.Sprintf("%d waiters", len(muslWaiters)), fmt.Sprintf("missing %v", missing))
	if !ok {
		return
	}

	// On both architectures: the PI mutex is known by its op, its owner by
	// its word.
	main, rcHolder, piHolder := t.one("main"), t.one("rc_holder"), t.one("pi_holder")
	l, has := x.lockOf(t.one("pi_wait"))
	g.check("waitsmusl", "a musl PI mutex names its owner from the word",
		has && l.Flavor == collector.LockFlavorPI && l.OwnerTID == piHolder,
		fmt.Sprintf("pi, owner %d", piHolder), lockString(l, has))

	// No owner is ever named that is not the planted one.
	planted := map[string]int{"ec_wait": main, "rc_wait": rcHolder, "rb_wait": main, "pi_wait": piHolder}
	var wrong []string
	for _, r := range muslWaiters {
		l, has := x.lockOf(t.one(r))
		if has && l.OwnerTID != 0 && l.OwnerTID != planted[r] {
			wrong = append(wrong, fmt.Sprintf("%s: %d", r, l.OwnerTID))
		}
	}
	g.check("waitsmusl", "no wait names an owner other than the one planted", len(wrong) == 0, "none", fmt.Sprint(wrong))

	if runtime.GOARCH == "amd64" {
		checkWaitsMuslFrameless(g, t, x)
		return
	}
	checkWaitsMuslFramed(g, t, x)
}

// checkWaitsMuslFramed grades Alpine's aarch64 musl, whose primitives keep
// frame records: each wait is named by its primitive, and reaches its own
// function.
func checkWaitsMuslFramed(g *grader, t *waitsTarget, x waitsIndex) {
	main, rcHolder := t.one("main"), t.one("rc_holder")
	type want struct {
		role   string
		fn     string
		kind   collector.WaitKind
		flavor collector.LockFlavor
		owner  int
		why    collector.OwnerUnknown
	}
	wants := []want{
		{"ec_wait", "wait_ec", collector.WaitKindLock, collector.LockFlavorMutex, main, collector.OwnerKnown},
		{"rc_wait", "wait_rc", collector.WaitKindLock, collector.LockFlavorMutex, rcHolder, collector.OwnerKnown},
		{"rb_wait", "wait_rb", collector.WaitKindLock, collector.LockFlavorMutex, main, collector.OwnerKnown},
		{"nm_wait", "wait_nm", collector.WaitKindLock, collector.LockFlavorMutex, 0, collector.OwnerNotRecorded},
		{"stale_wait", "wait_stale", collector.WaitKindLock, collector.LockFlavorMutex, 0, collector.OwnerStaleTID},
		{"rw_wait", "wait_rw", collector.WaitKindLock, collector.LockFlavorRWLock, 0, collector.OwnerNotRecorded},
		{"cond_wait", "wait_cond", collector.WaitKindCondition, collector.LockFlavorCondition, 0, collector.OwnerNotALock},
		{"sem_waiter", "wait_sem", collector.WaitKindCondition, collector.LockFlavorCondition, 0, collector.OwnerNotALock},
		{"join_wait", "wait_join", collector.WaitKindCondition, collector.LockFlavorCondition, 0, collector.OwnerNotALock},
	}
	claims := map[string]string{
		"ec_wait":    "an errorcheck mutex names its owner from musl's word",
		"rc_wait":    "a recursive mutex names its owner from musl's word",
		"rb_wait":    "a robust mutex names its owner from musl's word",
		"nm_wait":    "a normal mutex records no owner: musl stores EBUSY in its word",
		"stale_wait": "a mutex whose owner exited holding it names no thread",
		"rw_wait":    "an rwlock a writer holds records no owner",
		"cond_wait":  "a condition variable wait is a condition, owned by nothing",
		"sem_waiter": "a semaphore wait is a condition, owned by nothing",
		"join_wait":  "a join is a condition, owned by nothing",
	}
	for _, w := range wants {
		b := x.blocked[t.one(w.role)]
		l, has := x.lockOf(t.one(w.role))
		got := fmt.Sprintf("%s, %s, reaches %s: %v", b.Kind, lockString(l, has), w.fn, stackHas(b.Stack, w.fn))
		ok := b.Kind == w.kind && has && l.Flavor == w.flavor && l.OwnerTID == w.owner && l.Unknown == w.why && stackHas(b.Stack, w.fn)
		g.check("waitsmusl", claims[w.role], ok,
			fmt.Sprintf("%s, %s, owner %d %s, reaches %s", w.kind, w.flavor, w.owner, w.why, w.fn), got)
	}
}

// checkWaitsMuslFrameless grades Alpine's x86_64 musl, which keeps no frame
// pointers: a lock wait's stack names no primitive, so it is unclassified,
// and nothing is read as its owner.
func checkWaitsMuslFrameless(g *grader, t *waitsTarget, x waitsIndex) {
	var got []string
	ok := true
	for _, r := range muslWaiters {
		if r == "pi_wait" {
			continue
		}
		b := x.blocked[t.one(r)]
		l, has := x.lockOf(t.one(r))
		if b.Kind != collector.WaitKindFutexUnclassified || !has || l.OwnerTID != 0 ||
			(l.Unknown != collector.OwnerUnsymbolized && l.Unknown != collector.OwnerNotRecognized) {
			ok = false
		}
		got = append(got, fmt.Sprintf("%s %s %s", r, b.Kind, lockString(l, has)))
	}
	sort.Strings(got)
	g.check("waitsmusl", "in a musl that keeps no frame pointers a lock wait is unclassified, and no owner is read",
		ok, "futex_unclassified, owner unknown: unsymbolized or not_recognized", strings.Join(got, "; "))
}
