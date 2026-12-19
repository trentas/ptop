//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	"golang.org/x/sys/unix"
)

// ─── uprobemulti: uprobes without CAP_SYS_ADMIN (#218) ─────────────────────

// checkUprobeMulti grades the uprobe multi link as the attach path, with the
// perf path behind it. The probe is gopause on this process, because its
// answer is planted exactly: with the automatic GC off, a forced cycle stops
// the world twice.
//
// It attaches four ways, each from a thread of its own:
//   - with every capability: the multi link;
//   - with CAP_SYS_ADMIN cleared on the attaching thread: the multi link still,
//     which is the point of #218;
//   - with the multi link switched off: the perf path, the fallback;
//   - with both: no path, and an error that names the perf path's refusal and
//     why the multi link was not tried. This is the control: it shows the
//     cleared capability is what the perf path needs.
//
// A kernel that does not take the link (before 6.6) is a condition of the
// host: the case skips there.
func checkUprobeMulti(g *grader, pid int) {
	caps := bpf.GetCapStatus()
	if strings.Contains(caps.UprobeMultiErr, "not supported") {
		g.skip("uprobemulti", "the uprobe multi link", "this kernel does not take it: "+caps.UprobeMultiErr)
		return
	}
	got := "attached"
	if !caps.UprobeMulti {
		got = orNone(caps.UprobeMultiErr)
	}
	g.check("uprobemulti", "--caps: a multi link attaches without CAP_SYS_ADMIN, measured", caps.UprobeMulti,
		"attached", got)

	const cycles = 10
	old := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(old)
	want := fmt.Sprintf("%d (two a cycle), at most 2 more", 2*cycles)

	for _, arm := range []struct {
		name       string
		noSysAdmin bool
		noMulti    bool
		mode       string
	}{
		{name: "every capability", mode: bpf.UprobeAttachMulti},
		{name: "CAP_SYS_ADMIN cleared", noSysAdmin: true, mode: bpf.UprobeAttachMulti},
		{name: "the multi link off", noMulti: true, mode: bpf.UprobeAttachPerf},
	} {
		t, err := openGoPauseOnThread(pid, arm.noSysAdmin, arm.noMulti)
		if err != nil {
			g.broken("uprobemulti", arm.name+": attach gopause", err)
			continue
		}
		g.check("uprobemulti", arm.name+": the path the uprobes took", t.AttachMode() == arm.mode,
			arm.mode, orNone(t.AttachMode()))
		n, err := plantPauses(t, cycles)
		_ = t.Close()
		if err != nil {
			g.broken("uprobemulti", arm.name+": read the pauses", err)
			continue
		}
		g.check("uprobemulti", fmt.Sprintf("%s: stop-the-worlds for %d forced GC cycles", arm.name, cycles),
			n >= 2*cycles && n <= 2*cycles+2, want, fmt.Sprint(n))
	}

	t, err := openGoPauseOnThread(pid, true, true)
	if err == nil {
		_ = t.Close()
	}
	got = "attached"
	if err != nil {
		got = err.Error()
	}
	g.check("uprobemulti", "control, CAP_SYS_ADMIN cleared and the multi link off: the perf path is refused",
		err != nil && strings.Contains(got, "permission denied") && strings.Contains(got, "uprobe multi link"),
		"permission denied, naming the multi link", got)

	// The probe set carries the path, as a consumer reads it.
	s := collector.NewSet(collector.SetConfig{PID: pid, Disable: allBut(collector.SubsystemGoPause)})
	var st collector.ProbeStatus
	for _, p := range s.Probes() {
		if p.Name == collector.SubsystemGoPause {
			st = p
		}
	}
	s.Stop()
	g.check("uprobemulti", "the probe set: gopause's attach path", st.State == collector.ProbeActive && st.Attach == bpf.UprobeAttachMulti,
		"active, "+bpf.UprobeAttachMulti, fmt.Sprintf("%s, %s", st.State, orNone(st.Attach)))
}

// openGoPauseOnThread opens the tracer from a locked thread, with CAP_SYS_ADMIN
// cleared from that thread's effective set and the multi link switched off as
// asked. The thread is never handed back: its goroutine exits locked, and the
// runtime ends it with whatever capabilities it was left.
func openGoPauseOnThread(pid int, noSysAdmin, noMulti bool) (*bpf.GoPauseTracer, error) {
	type result struct {
		t   *bpf.GoPauseTracer
		err error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: see above
		if noSysAdmin {
			if err := clearSysAdminOnThisThread(); err != nil {
				done <- result{err: fmt.Errorf("clear CAP_SYS_ADMIN: %w", err)}
				return
			}
		}
		if noMulti {
			restore := bpf.DisableUprobeMultiForSelftest()
			defer restore()
		}
		t, err := bpf.OpenGoPauseTracer(pid)
		done <- result{t, err}
	}()
	r := <-done
	return r.t, r.err
}

func clearSysAdminOnThisThread() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	const capSysAdmin = 21
	data[0].Effective &^= 1 << capSysAdmin
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	if data[0].Effective&(1<<capSysAdmin) != 0 {
		return errors.New("still effective after capset")
	}
	return nil
}

// plantPauses forces cycles GC cycles and returns the pauses the tracer
// counted over them.
func plantPauses(t *bpf.GoPauseTracer, cycles int) (uint64, error) {
	before, err := t.Totals()
	if err != nil {
		return 0, err
	}
	for i := 0; i < cycles; i++ {
		runtime.GC()
	}
	after, err := t.Totals()
	if err != nil {
		return 0, err
	}
	return after.Count - before.Count, nil
}

// checkAttachPath grades the path a probe's planted case attached on: the
// multi link wherever the kernel takes one (#218). Without this, a lane that
// fell back to the perf path would pass its case as root and fail on a host
// without CAP_SYS_ADMIN.
func checkAttachPath(g *grader, axis, mode string) {
	if caps := bpf.GetCapStatus(); !caps.UprobeMulti {
		g.skip(axis, "the uprobe multi link", "this kernel did not take one: "+orNone(caps.UprobeMultiErr))
		return
	}
	g.check(axis, "the uprobes took the multi link (#218)", mode == bpf.UprobeAttachMulti,
		bpf.UprobeAttachMulti, orNone(mode))
}
