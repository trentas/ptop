//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodereached: what the kernel refused at a ceiling (#231) ───────────────
//
// The errno each pod got, and how often, is the answer. The first is at a limit of
// its container's and the second at one of its pod's, which is a cgroup above. A full
// conntrack table is graded by nodelimits, which fills one.

//go:embed testdata/nodereached.c
var nodeReachedSource []byte

const reachedStarts = 3

func checkNodeReached(g *grader, _ int) {
	const axis = "nodereached"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil {
		g.skip(axis, "refusals by pod", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	handed, memory := hasField(string(ctrl), "pids"), hasField(string(ctrl), "memory")
	if !handed {
		g.skip(axis, "forks refused by pids.max", "the pids controller is not handed to /sys/fs/cgroup's children")
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodereached-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodereached", nodeReachedSource, []string{"-O1", "-pthread"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodereached-%d", os.Getpid())
	defer removeCgroups(base)
	type plant struct {
		pod     nodePod
		run     *runningPod
		n       [5]int // ports, ports to an IPv6 one, descriptors, forks, connects given up on
		limited string // whose pids.max it is
	}
	plants := []*plant{
		{n: [5]int{7, 3, 11, 6, 0}, limited: "container"},
		{n: [5]int{0, 0, 0, 4, 5}, limited: "pod"},
	}
	for i, p := range plants {
		p.pod = nodePod{base: base, uid: fmt.Sprintf("%08x-0231-4c10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0231cc%02d", i), 8)}
		defer p.pod.rmdir()
		if err := p.pod.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		if handed {
			var why error
			for _, d := range []string{base, p.pod.slice()} {
				why = errors.Join(why, os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+pids"), 0))
			}
			at := p.pod.dir()
			if p.limited == "pod" {
				at = p.pod.slice()
			}
			if why = errors.Join(why, os.WriteFile(filepath.Join(at, "pids.max"), []byte("8"), 0)); why != nil {
				broken("the pods' limits", why)
				return
			}
		} else {
			p.n[3] = 0
		}
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	for _, p := range plants {
		const setup = `ip link set lo up && ip route add 198.18.0.0/15 dev lo && echo "41000 41004" > /proc/sys/net/ipv4/ip_local_port_range && exec "$@"`
		args := []string{"-n", "sh", "-c", setup, "sh", bin}
		for _, n := range p.n {
			args = append(args, strconv.Itoa(n))
		}
		if p.run, err = startIn(p.pod, "unshare", args...); err != nil {
			broken("a pod", err)
			return
		}
		defer p.run.stop()
	}

	nextInterval()
	from := time.Now()
	for _, p := range plants {
		var got [4]int
		_, err := io.WriteString(p.run.in, "x")
		line, err1 := p.run.line()
		_, err2 := fmt.Sscan(line, &got[0], &got[1], &got[2], &got[3])
		if err := errors.Join(err, err1, err2); err != nil || got != [4]int(p.n[:4]) {
			broken("what a pod was refused", fmt.Errorf("%q, want %v: %w", line, p.n[:4], err))
			return
		}
	}
	intruders := 0
	if handed { // started in the second pod's cgroup, as a container's runtime does
		for range reachedStarts {
			run, err := startIn(plants[1].pod, "true")
			if run != nil {
				run.stop()
			}
			if !errors.Is(err, unix.EAGAIN) {
				broken("a start in a pod at its limit", fmt.Errorf("want EAGAIN, got %v", err))
				return
			}
			intruders++
		}
	}
	if handed && memory { // another limit, of the same cgroup
		if err := fillMemory(plants[1].pod, dir); err != nil {
			broken("memory.max", err)
			return
		}
	}
	time.Sleep(10 * time.Millisecond)
	req := &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: []string{plants[0].pod.uid, plants[1].pod.uid}}
	s, err := rec.Summarize(context.Background(), req)
	if err != nil || len(s.Workloads) != 2 {
		broken("a summary", fmt.Errorf("%d workloads, %v", len(s.GetWorkloads()), err))
		return
	}
	events := map[pb.NodeEventKind][]string{}
	_, d, err := nodeDump(rec, &pb.DumpRequest{From: req.From, To: req.To, PodUids: req.PodUids, Kinds: []pb.NodeEventKind{
		pb.NodeEventKind_NODE_EVENT_KIND_PORTS_EXHAUSTED, pb.NodeEventKind_NODE_EVENT_KIND_FD_REFUSED, pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED,
	}})
	if err != nil {
		broken("a dump", err)
		return
	}
	forks := map[string]uint64{}
	for _, ev := range d {
		l := ev.GetLimitReached()
		if l == nil {
			continue
		}
		say := strings.TrimPrefix(l.Resource.String(), "NODE_LIMIT_RESOURCE_")
		for _, w := range []string{l.Comm, l.Remote} {
			if w != "" {
				say += " " + w
			}
		}
		if ev.Kind == pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED {
			switch o := l.LimitOwner; {
			case o == nil:
				say += ", whose limit is not told"
			case o.CgroupId == ev.Owner.CgroupId:
				say += ", its own limit"
			case strings.HasPrefix(ev.Owner.CgroupPath, strings.TrimSuffix(o.CgroupPath, "/")+"/") && strings.HasSuffix(plants[1].pod.slice(), o.CgroupPath):
				say += ", the pod's limit"
			default:
				say += ", the limit of " + o.CgroupPath
			}
			forks[ev.Owner.PodUid+" "+say] += ev.GetCounted().GetCount()
			continue
		}
		if !slices.Contains(events[ev.Kind], say) { // one an interval
			events[ev.Kind] = append(events[ev.Kind], say)
		}
	}
	for _, c := range []struct {
		kind pb.NodeEventKind
		what string
		n    [2]int
		say  string
	}{
		{pb.NodeEventKind_NODE_EVENT_KIND_PORTS_EXHAUSTED, "connects with no local port left, by destination", [2]int{plants[0].n[0] + plants[0].n[1], 0}, "PORTS 127.0.0.1:82, PORTS [::1]:82"},
		{pb.NodeEventKind_NODE_EVENT_KIND_FD_REFUSED, "descriptors refused, by process: open, dup, fcntl and socket", [2]int{plants[0].n[2], 0}, "PROCESS_FDS nodereached"},
		{pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED, "forks refused by pids.max, the container's own and the pod's", [2]int{plants[0].n[3], plants[1].n[3] + intruders}, ""},
	} {
		if c.kind == pb.NodeEventKind_NODE_EVENT_KIND_FORK_REFUSED && !handed {
			continue
		}
		a, b := failCount(s.Workloads[0], c.kind), failCount(s.Workloads[1], c.kind)
		if a.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL {
			g.skip(axis, c.what, rec.Probe().Detail)
			continue
		}
		g.check(axis, c.what, failIs(s, a, uint64(c.n[0])) && failIs(s, b, uint64(c.n[1])), fmt.Sprintf("%d, %d", c.n[0], c.n[1]), failSay(a)+", "+failSay(b))
		if c.say != "" {
			slices.Sort(events[c.kind])
			got := strings.Join(events[c.kind], ", ")
			g.check(axis, "  told as", got == c.say, c.say, got)
			continue
		}
		own := "CGROUP_PIDS nodereached, its own limit"
		above := "CGROUP_PIDS nodereached, the pod's limit"
		comm, _ := os.ReadFile("/proc/self/comm")
		started := strings.Replace(above, "nodereached", strings.TrimSpace(string(comm)), 1)
		want := map[string]uint64{
			plants[0].pod.uid + " " + own: uint64(plants[0].n[3]), plants[1].pod.uid + " " + above: uint64(plants[1].n[3]),
			plants[1].pod.uid + " " + started: uint64(intruders),
		}
		g.check(axis, "  told with who asked and whose limit it was", maps.Equal(forks, want) || a.Count == nil || b.Count == nil, fmt.Sprint(want), fmt.Sprint(forks))
	}
	// No port left is no connection given up, and one given up had a port.
	const failure = pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE
	a, b := failCount(s.Workloads[0], failure), failCount(s.Workloads[1], failure)
	reason := ""
	for _, r := range b.Rows {
		reason += r.GetConnection().GetReason()
	}
	g.check(axis, "connects that failed otherwise: none of the first's, and the second's given up on", failIs(s, a, 0) && failIs(s, b, uint64(plants[1].n[4])) && reason == "abandoned",
		fmt.Sprintf("0, %d abandoned", plants[1].n[4]), fmt.Sprintf("%s, %s %s", failSay(a), failSay(b), reason))
}

// fillMemory writes a file larger than a container's memory.max from inside it, and
// returns once the kernel has counted that it was reached.
func fillMemory(p nodePod, dir string) error {
	for _, d := range []string{p.base, p.slice()} {
		if err := os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+memory"), 0); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(p.dir(), "memory.max"), []byte(strconv.Itoa(8<<20)), 0); err != nil {
		return err
	}
	out, err := os.Create(filepath.Join(dir, "filler"))
	if err != nil {
		return err
	}
	defer out.Close()
	cmd := exec.Command("sh", "-c", `echo 0 > "$1/cgroup.procs" && exec head -c 33554432 /dev/zero`, "sh", p.dir())
	cmd.Stdout = out
	// The pod's own are out of the way: pids.max has no room for one more.
	if err := os.WriteFile(filepath.Join(p.slice(), "pids.max"), []byte("max"), 0); err != nil {
		return err
	}
	// Where the directory is a tmpfs the kernel can free none of it, and kills the writer.
	var killed *exec.ExitError
	if err := cmd.Run(); err != nil && !(errors.As(err, &killed) && killed.ExitCode() == -1) {
		return err
	}
	b, err := os.ReadFile(filepath.Join(p.dir(), "memory.events"))
	if err == nil && (strings.Contains(string(b), "\nmax 0\n") || !strings.Contains(string(b), "\nmax ")) {
		err = fmt.Errorf("it was not reached: %q", b)
	}
	return err
}
