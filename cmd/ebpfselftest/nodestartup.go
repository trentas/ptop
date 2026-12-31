//go:build linux && ebpf

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	"github.com/trentas/ptop/internal/serve"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodestartup: the start of each new container of the machine (#243) ───
//
// The startup case's server runs in a container of its own, and is graded by that case's
// checks. Beside it others start and end, so that a time or a thread of one in another's
// document fails them.

const (
	startCap    = bpf.StartupSlots
	startMany   = startCap + 8
	startSettle = 400 * time.Millisecond // from a container's making to its start, as a runtime takes
	startLimit  = 4 * time.Second        // the window
)

// nodeStartupBorn makes a container and is its first process, in as little time as there can
// be between the two. It forks at once.
const nodeStartupBorn = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv)
{
    if (argc == 1) {
        for (int i = 0; i < 4; i++)
            if (fork() == 0)
                _exit(0);
        while (wait(0) > 0)
            ;
        return 0;
    }
    if (mkdir(argv[1], 0755) != 0)
        return 1;
    // struct clone_args, which is not in every libc's headers: CLONE_INTO_CGROUP and
    // CLONE_VFORK, the exit signal, and the cgroup.
    uint64_t a[11] = {0x200000000ULL | 0x4000, [4] = SIGCHLD, [10] = open(argv[1], O_RDONLY)};
    long pid = syscall(435, a, sizeof(a)); // clone3
    if (pid == 0) {
        execl(argv[0], argv[0], (char *)0);
        _exit(2);
    }
    int st = 0;
    return pid < 0 || waitpid(pid, &st, 0) != pid || st != 0;
}
`

func checkNodeStartup(g *grader, _ int) {
	const axis = "nodestartup"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "a container's start", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodestartup-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "startup", startupSource, []string{"-O1", "-g", "-pthread"})
	if err != nil {
		broken("build startup.c", err)
		return
	}
	pause, err := buildC(dir, "pause", []byte("#include <unistd.h>\nint main(){usleep(200000);return 0;}\n"), nil)
	if err != nil {
		broken("build a pause", err)
		return
	}

	born, err := buildC(dir, "born", []byte(nodeStartupBorn), []string{"-static"}) // no loader before its forks
	if err != nil {
		broken("build a container's first process", err)
		return
	}

	files, err := newStartFiles(dir)
	if err != nil {
		broken("the files a start turns to", err)
		return
	}
	defer files.done()

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodestartup-%d", os.Getpid())
	defer removeCgroups(base)
	made := 0
	name := func() nodePod {
		made++
		return nodePod{base: base, uid: fmt.Sprintf("%08x-0243-4b10-8c4e-%012x", os.Getpid(), made), cid: strings.Repeat(fmt.Sprintf("0243%04x", made), 8)}
	}
	pod := func() (nodePod, error) { p := name(); return p, p.mkdir() }
	in := func(dir string, args ...string) (*exec.Cmd, *bytes.Buffer, error) {
		cg, err := os.Open(dir)
		if err != nil {
			return nil, nil, err
		}
		defer cg.Close()
		cmd := exec.Command(args[0], args[1:]...)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		out := &bytes.Buffer{}
		cmd.Stdout = out
		return cmd, out, cmd.Start()
	}

	rec, err := node.Start(node.Options{Budget: noBudget, StartupWindow: startLimit, Watch: bpf.NodeOptions{Startup: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	read := func(uids ...string) (*pb.ReadStartupsResponse, []*pb.Startup) {
		res, docs := rec.ReadStartups(&pb.ReadStartupsRequest{PodUids: uids})
		var out []*pb.Startup
		for _, d := range docs {
			out = append(out, serve.StartupPB(d))
		}
		return res, out
	}
	if res, _ := read(); res.NotWatched != 0 {
		broken("follow containers' starts", errors.New(res.NotWatchedDetail))
		return
	}
	of := func(uid string) *pb.Startup {
		var d []*pb.Startup
		waitUntil(startLimit+3*time.Second, func() bool { _, d = read(uid); return len(d) > 0 })
		if len(d) == 0 {
			return &pb.Startup{}
		}
		return d[0]
	}
	missed := func() *pb.NodeStartupsMissed { r, _ := read(); return r.NotObserved }

	// theirs is how many starts of the machine's other containers were followed in a time:
	// each has had a window.
	theirs := func(from, to time.Time) (n int) {
		res, docs := read()
		for i, s := range res.Starts {
			at := s.Time.AsTime()
			if !strings.HasPrefix("/sys/fs/cgroup"+s.Owner.CgroupPath, base) && at.Before(to) && at.Add(time.Duration(docs[i].DurationNs)).After(from) {
				n++
			}
		}
		return n
	}

	// One that is made and started at once, and forks at once. A document
	// that begins before the rest is attached is short of its children, or has no end.
	began := time.Now()
	first := name()
	if err := os.MkdirAll(first.slice(), 0o755); err != nil {
		broken("a pod", err)
		return
	}
	defer first.rmdir()
	if out, err := exec.Command(born, first.dir()).CombinedOutput(); err != nil {
		broken("a container that starts at once", fmt.Errorf("%w: %s", err, out))
		return
	}
	what := "neither"
	waitUntil(startLimit+2*time.Second, func() bool {
		res, d := read(first.uid)
		switch {
		case len(d) == 1 && d[0].End == pb.StartupEnd_STARTUP_END_EXITED && d[0].Threads == 5 && res.NotObserved.NotAttached == 0:
			what = "followed"
		case len(d) == 0 && res.NotObserved.NotAttached > 0:
			what = "counted"
		case len(d) > 0:
			what = fmt.Sprintf("%v with %d threads, and %d counted", d[0].End, d[0].Threads, res.NotObserved.NotAttached)
		}
		return what != "neither"
	})
	g.check(axis, "a container that runs as soon as it is made: followed with its 4 children, or counted as not", what == "followed" || what == "counted", "one of the two", what)

	// ── a server, with others beside it ──
	server, err1 := pod()
	worker, err2 := pod()
	silent, err3 := pod()
	sandbox, err4 := pod()
	// A name as long as a container's, that is no id.
	service := filepath.Join(base, "some-"+strings.Repeat("unit", 16)+".service")
	// The worker's runtime puts its process in a cgroup of its own, below the container's.
	inner := filepath.Join(worker.dir(), "init")
	if err := errors.Join(err1, err2, err3, err4, os.Mkdir(service, 0o755), os.Mkdir(inner, 0o755)); err != nil {
		broken("the containers", err)
		return
	}
	var others []*exec.Cmd
	defer func() {
		for _, c := range others {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
		removeCgroups(inner)
		for _, p := range []nodePod{server, worker, silent, sandbox} {
			p.rmdir()
		}
		removeCgroups(service)
	}()
	time.Sleep(startSettle)
	before := time.Now()
	for _, o := range []struct {
		dir  string
		args []string
	}{
		{inner, []string{"/bin/sh", "-c", "sleep 0.3 & sleep 0.6; exit 3"}},
		{silent.dir(), []string{"/bin/sleep", "8"}},
		{sandbox.dir(), []string{pause}},
		{service, []string{"/bin/sleep", "0.3"}},
	} {
		c, _, err := in(o.dir, o.args...)
		if err != nil {
			broken("a container's start", err)
			return
		}
		others = append(others, c)
	}
	r, err := startupAmong("serve DEP PORT", func(args string) (*pb.Startup, string, error) {
		c, out, err := in(server.dir(), "/bin/sh", "-c", "exec "+bin+" "+args)
		if err != nil {
			return nil, "", err
		}
		_ = c.Wait() // it exits with 3
		if code := c.ProcessState.ExitCode(); code != 3 {
			return nil, "", fmt.Errorf("the server exited with %d: %s", code, out)
		}
		return of(server.uid), out.String(), nil
	})
	if err != nil {
		broken("the server's start", err)
		return
	}
	gradeStartupServe(g, axis, "a container", r)
	res, _ := read(server.uid)
	if len(res.Starts) == 1 {
		s := res.Starts[0]
		at := s.Time.AsTime()
		g.check(axis, "whose it is, and when", s.Owner.PodUid == server.uid && s.Owner.ContainerId == server.cid && !at.Before(before.Add(-10*time.Millisecond)) && at.Before(before.Add(300*time.Millisecond)),
			fmt.Sprintf("%s, within 300ms of %v", server.uid, before.Format("15:04:05.000")), fmt.Sprintf("%s, %v", s.Owner.PodUid, at.Local().Format("15:04:05.000")))
	} else {
		g.check(axis, "whose it is, and when", false, "one start", fmt.Sprint(len(res.Starts)))
	}

	w := of(worker.uid)
	g.check(axis, "a worker: it ends at its exit, with no listener, and its threads are its own",
		w.End == pb.StartupEnd_STARTUP_END_EXITED && w.NoAccept == pb.StartupNoAccept_STARTUP_NO_ACCEPT_NO_LISTENER && w.Exit.GetStatus() == 3 && w.Threads == 3 && w.Execs == 3,
		"EXITED with 3, NO_LISTENER, 3 threads, 3 execs", fmt.Sprintf("%v with %d, %v, %d threads, %d execs", w.End, w.Exit.GetStatus(), w.NoAccept, w.Threads, w.Execs))
	startupAddsUp(g, axis, "a worker", w)
	q := of(silent.uid)
	g.check(axis, "one that nobody connects to and that goes on: the window ends, and it slept through it",
		q.End == pb.StartupEnd_STARTUP_END_DEADLINE && q.DurationNs == uint64(startLimit) && startupSum(q.Total) == q.DurationNs && q.Total.GetSleepingNs() > q.DurationNs*9/10,
		fmt.Sprintf("DEADLINE, %v, all of it one thread's", startLimit), fmt.Sprintf("%v, %v, %v of threads, %v asleep", q.End, time.Duration(q.DurationNs), time.Duration(startupSum(q.Total)), time.Duration(q.Total.GetSleepingNs())))

	// A second exec in a container that has started.
	if c, _, err := in(silent.dir(), "/bin/true"); err != nil || c.Wait() != nil {
		broken("an exec in a container that runs", err)
		return
	}
	_ = others[1].Process.Kill()
	for _, c := range others {
		_ = c.Wait()
	}
	time.Sleep(time.Second)
	all, _ := read()
	m := all.NotObserved
	ours := len(all.Starts) + int(m.NotAttached) - theirs(began, time.Now())
	g.check(axis, "a pod's pause, a service, and a second exec are no starts; the pause is counted",
		ours == 4 && m.PodSandboxes == 1 && m.NoWindow == 0,
		"4, 1 pause", fmt.Sprintf("%d, %d pause", ours, m.PodSandboxes))

	// ── files ──
	// In the second window: the first is another's, which is over before the files are read.
	brief, err1 := pod()
	reads, err2 := pod()
	if err := errors.Join(err1, err2); err != nil {
		broken("a container that reads files", err)
		return
	}
	defer reads.rmdir()
	defer brief.rmdir()
	time.Sleep(startSettle)
	if c, _, err := in(brief.dir(), "/bin/sleep", "0.05"); err != nil {
		broken("a brief container", err)
		return
	} else {
		defer func() { _ = c.Wait() }()
	}
	if c, out, err := in(reads.dir(), files.bin, files.vol, files.app); err != nil || c.Wait() != nil {
		broken("a container that reads files", fmt.Errorf("%v: %s", err, out))
		return
	}
	gradeStartFiles(g, axis, "a container", of(reads.uid))

	// ── more than there are windows ──
	var pods []nodePod
	var running []*exec.Cmd
	defer func() {
		for _, p := range pods {
			p.rmdir()
		}
	}()
	for range startMany {
		p, err := pod()
		if err != nil {
			broken("many containers", err)
			return
		}
		pods = append(pods, p)
	}
	time.Sleep(startSettle)
	began = time.Now()
	for _, p := range pods {
		c, _, err := in(p.dir(), "/bin/sleep", "1.5")
		if err != nil {
			broken("many containers", err)
			return
		}
		running = append(running, c)
	}
	var open uint32
	waitUntil(time.Second, func() bool { r, _ := read(); open = r.Open; return open == startCap })
	for _, c := range running {
		_ = c.Wait()
	}
	ended := time.Now()
	followed, whole := 0, 0
	waitUntil(3*time.Second, func() bool {
		followed, whole = 0, 0
		for _, p := range pods {
			if _, d := read(p.uid); len(d) == 1 {
				followed++
				if d[0].End == pb.StartupEnd_STARTUP_END_EXITED && d[0].Threads == 1 && startupSum(d[0].Total) == d[0].DurationNs {
					whole++
				}
			}
		}
		return followed == startCap
	})
	right, other := followed == startCap && missed().NoWindow == startMany-startCap, 0
	if !right { // another container of the machine's may have had a window, or found none
		time.Sleep(startLimit)
		other = theirs(began, ended)
		right = other > 0 && followed < startCap && missed().NoWindow >= uint64(startMany-followed)
	}
	g.check(axis, fmt.Sprintf("%d at once: %d are followed, and the rest are counted", startMany, startCap), open == startCap && right,
		fmt.Sprintf("%d open, %d and %d", startCap, startCap, startMany-startCap), fmt.Sprintf("%d open, %d and %d, beside %d of others'", open, followed, missed().NoWindow, other))
	g.check(axis, "  each has its own document, with its one thread's time alone", followed > 0 && whole == followed, fmt.Sprint(followed), fmt.Sprint(whole))

	// With the names the cgroupfs driver gives.
	last := name()
	lastPod := filepath.Join(base, "kubepods", "burstable", "pod"+last.uid)
	lastDir := filepath.Join(lastPod, last.cid)
	if err := os.MkdirAll(lastDir, 0o755); err != nil {
		broken("one more container", err)
		return
	}
	defer removeCgroups(lastDir, lastPod, filepath.Join(base, "kubepods", "burstable"), filepath.Join(base, "kubepods"))
	time.Sleep(startSettle)
	c, _, err := in(lastDir, "/bin/sh", "-c", "sleep 0.2; exit 5")
	if err != nil {
		broken("one more container", err)
		return
	}
	_ = c.Wait()
	d := of(last.uid)
	g.check(axis, "the windows are used again, and have nothing of the last ones'", d.Exit.GetStatus() == 5 && d.Threads == 2 && d.Execs == 2 && len(d.Milestones) == 2 && d.GetLost().String() == (&pb.StartupLost{}).String(),
		"exit 5, 2 threads, 2 execs, 2 milestones, lost {}", fmt.Sprintf("exit %d, %d threads, %d execs, %d milestones, lost {%v}", d.Exit.GetStatus(), d.Threads, d.Execs, len(d.Milestones), d.GetLost()))
	startupAddsUp(g, axis, "a window used again", d)
}
