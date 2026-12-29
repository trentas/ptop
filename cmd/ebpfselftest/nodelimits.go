//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodelimits: the kernel's ceilings, and the level against each (#231) ───
//
// Two pods, each with a network namespace of its own, and the same resources in
// both: one at its ceilings, by the kernel's own word, and one short of them. A
// figure read in the wrong place is then the other's, or the machine's.

//go:embed testdata/nodelimits.c
var nodeLimitsSource []byte

// limitPod is what a pod plants. 0: as many as the kernel gives.
type limitPod struct {
	pod                    nodePod
	run                    *runningPod
	backlog, queued        int
	ports, over            int
	portRange, reserved    string
	usable                 int // of portRange, without reserved
	soft, fds              int
	children, pidsMax      int
	flows, stale, lasting  int // connections tracked, and neighbours of both kinds
	held                   int
	noPort, noFD, noThread unix.Errno
}

func (p *limitPod) pid() int { return p.run.cmd.Process.Pid }

func (p *limitPod) in(args ...string) (string, error) {
	out, err := exec.Command("nsenter", append([]string{"-t", strconv.Itoa(p.pid()), "-n"}, args...)...).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), err
}

const limitMemory = 64 << 20

func checkNodeLimits(g *grader, _ int) {
	const axis = "nodelimits"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	ctrl, err := os.ReadFile("/sys/fs/cgroup/cgroup.subtree_control")
	if err != nil {
		g.skip(axis, "ceilings and their levels", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	handed := hasField(string(ctrl), "pids") && hasField(string(ctrl), "memory")
	if !handed {
		g.skip(axis, "pids.max and memory.max", "the pids and memory controllers are not handed to /sys/fs/cgroup's children")
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodelimits-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodelimits", nodeLimitsSource, []string{"-O1"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodelimits-%d", os.Getpid())
	defer removeCgroups(base)
	full := &limitPod{backlog: 4, queued: 5, over: 2, portRange: "40000 40011", reserved: "39000,40003-40004", usable: 10,
		soft: 60, pidsMax: 6, flows: 30, stale: 5, lasting: 3}
	some := &limitPod{backlog: 7, queued: 2, ports: 3, portRange: "41000 41019", usable: 20,
		soft: 100, fds: 25, children: 2, pidsMax: 50, flows: 12, stale: 2, lasting: 4}
	pods := []*limitPod{full, some}
	for i, p := range pods {
		p.pod = nodePod{base: base, uid: fmt.Sprintf("%08x-0231-4b10-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0231ca%02d", i), 8)}
		defer p.pod.rmdir()
		if err := p.pod.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		if handed {
			var why error
			for _, d := range []string{base, p.pod.slice()} {
				why = errors.Join(why, os.WriteFile(filepath.Join(d, "cgroup.subtree_control"), []byte("+pids +memory"), 0))
			}
			why = errors.Join(why, os.WriteFile(filepath.Join(p.pod.dir(), "pids.max"), []byte(strconv.Itoa(p.pidsMax)), 0))
			if p == full {
				why = errors.Join(why, os.WriteFile(filepath.Join(p.pod.dir(), "memory.max"), []byte(strconv.Itoa(limitMemory)), 0))
			}
			if why != nil {
				broken("the pods' limits", why)
				return
			}
		} else if p == full {
			p.children = 2 // no ceiling to stop at
		}
		const setup = `ip link set lo up && echo "$1" > /proc/sys/net/ipv4/ip_local_port_range && echo "$2" > /proc/sys/net/ipv4/ip_local_reserved_ports && shift 2 && exec "$@"`
		args := []string{"-n", "sh", "-c", setup, "sh", p.portRange, p.reserved, bin}
		for _, n := range []int{p.backlog, p.queued, p.ports, p.over, p.soft, p.fds, p.children} {
			args = append(args, strconv.Itoa(n))
		}
		if p.run, err = startIn(p.pod, "unshare", args...); err != nil {
			broken("a pod", err)
			return
		}
		defer p.run.stop()
		line, err := p.run.line()
		if _, err1 := fmt.Sscan(line, &p.held, &p.noPort, &p.noFD, &p.noThread); err != nil || err1 != nil {
			broken("what a pod got", fmt.Errorf("%q: %w", line, errors.Join(err, err1)))
			return
		}
	}
	// What the kernel said is the answer the levels are graded against.
	said := []unix.Errno{full.noPort, full.noFD, full.noThread, some.noPort, some.noFD, some.noThread}
	at := []unix.Errno{unix.EADDRNOTAVAIL, unix.EMFILE, unix.EAGAIN, 0, 0, 0}
	if !handed {
		at[2] = 0
	}
	if !slices.Equal(said, at) {
		broken("the pods' ceilings", fmt.Errorf("the kernel said %v, want %v", said, at))
		return
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true, Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	read := func(req *pb.ReadLimitsRequest) map[pb.NodeLimitResource]*pb.NodeLimitReading {
		req.Top = 100
		out := map[pb.NodeLimitResource]*pb.NodeLimitReading{}
		r, err := rec.ReadLimits(context.Background(), req)
		if err != nil {
			broken("read the limits", err)
			return nil
		}
		for _, l := range r.Readings {
			out[l.Resource] = l
		}
		return out
	}
	// rows are a pod's of a resource, in short.
	rows := func(l *pb.NodeLimitReading, p *limitPod, more func(*pb.NodeLimit) string) string {
		var out []string
		for _, r := range l.GetRows() {
			if r.Owner.PodUid == p.pod.uid {
				out = append(out, limitSay(r)+more(r))
			}
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	both := func(l *pb.NodeLimitReading, more func(*pb.NodeLimit) string) string {
		return rows(l, full, more) + " | " + rows(l, some, more)
	}
	nothing := func(*pb.NodeLimit) string { return "" }
	check := func(what string, want, got string, l *pb.NodeLimitReading) {
		if len(l.GetGaps()) > 0 {
			got += fmt.Sprintf(" (gaps %q)", l.Gaps)
		}
		g.check(axis, what, got == want, want, got)
	}

	all := read(&pb.ReadLimitsRequest{})
	if all == nil {
		return
	}
	l := all[pb.NodeLimitResource_NODE_LIMIT_RESOURCE_ACCEPT_QUEUE]
	if symbols, err := os.ReadFile("/proc/kallsyms"); err == nil && !strings.Contains(string(symbols), " tcp_diag_dump") {
		g.skip(axis, "accept queues, and ports by destination", "this kernel has no tcp_diag")
	} else {
		check("each listener's queue: one more than the backlog fits",
			"127.0.0.1:81 5/5, 127.0.0.1:82 8/129 | 127.0.0.1:81 2/8, 127.0.0.1:82 3/129",
			func() string {
				short := func(p *limitPod) string {
					var out []string
					for _, r := range l.GetRows() {
						if r.Owner.PodUid == p.pod.uid && r.Owner.ContainerId == p.pod.cid {
							out = append(out, r.Local+" "+limitSay(r))
						}
					}
					slices.Sort(out)
					return strings.Join(out, ", ")
				}
				return short(full) + " | " + short(some)
			}(), l)

		l = all[pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PORTS]
		port := func(r *pb.NodeLimit) string {
			by := ""
			for _, c := range r.Consumers {
				by += fmt.Sprintf(" %d of its own", c.Count)
				if c.Owner.PodUid != r.Owner.PodUid {
					by += " (NOT)"
				}
			}
			return fmt.Sprintf(" to %s, %d over,%s", r.Remote, r.GetTimeWait(), by)
		}
		check("the ports held to each destination, of those the kernel may use, when connect() says there are none left",
			fmt.Sprintf("10/10 to 127.0.0.1:82, 2 over, 8 of its own, %d/10 to 127.0.0.1:81, 0 over, %d of its own | 2/20 to 127.0.0.1:81, 0 over, 2 of its own, 3/20 to 127.0.0.1:82, 0 over, 3 of its own", full.queued, full.queued),
			both(l, port), l)
	}

	l = all[pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PROCESS_FDS]
	planted := func(p *limitPod) string {
		for _, r := range l.GetRows() {
			if int(r.Process.GetPid()) == p.pid() {
				return limitSay(r) + " " + r.Process.Comm
			}
		}
		return "no row"
	}
	check("a process's descriptors against its soft limit, when open() says EMFILE", "60/60 nodelimits | 25/100 nodelimits", planted(full)+" | "+planted(some), l)

	if handed {
		l = all[pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CGROUP_PIDS]
		events, err := os.ReadFile(filepath.Join(full.pod.dir(), "pids.events"))
		if err != nil {
			broken("pids.events", err)
			return
		}
		counted := func(r *pb.NodeLimit) string { return fmt.Sprintf(" max %d", counter(r, "max")) }
		check("a cgroup's tasks against pids.max, when fork() says EAGAIN, and the times it did",
			"6/6 "+strings.TrimSpace(string(events))+" | 3/50 max 0", both(l, counted), l)
		if !strings.Contains(string(events), "max 1") {
			broken("the kernel's count of the forks refused", fmt.Errorf("%q", events))
		}

		l = all[pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CGROUP_MEMORY]
		var row *pb.NodeLimit
		mine := 0
		for _, r := range l.GetRows() {
			if r.Owner.PodUid == full.pod.uid || r.Owner.PodUid == some.pod.uid {
				row = r
				mine++
			}
		}
		g.check(axis, "a cgroup's memory against memory.max; shared memory is not told as reclaimable; one with no limit has no row",
			mine == 1 && row.GetCeiling() == limitMemory && row.GetLevel() >= 8<<20 && row.ReclaimableBytes != nil && row.GetLevel()-min(row.GetLevel(), row.GetReclaimableBytes()) >= 8<<20,
			fmt.Sprintf("1 row, of %d, 8388608 or more of it not reclaimable", limitMemory),
			fmt.Sprintf("%d rows, %s, %d reclaimable", mine, limitSay(row), row.GetReclaimableBytes()))
	}

	checkMachineLimits(g, axis, all)
	checkLimitNear(g, axis, rec, full, some, handed)
	checkNeighbours(g, axis, pods, func() *pb.NodeLimitReading {
		const n = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NEIGHBOURS
		return read(&pb.ReadLimitsRequest{Resources: []pb.NodeLimitResource{n}})[n]
	})
	checkConntrack(g, axis, rec, pods, func() *pb.NodeLimitReading {
		const c = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CONNTRACK
		return read(&pb.ReadLimitsRequest{Resources: []pb.NodeLimitResource{c}})[c]
	}, func(l *pb.NodeLimitReading) string { return both(l, nothing) })

	// Asked for one pod: its own rows, and what binds it from above.
	mine := func(req *pb.ReadLimitsRequest) (own, others int) {
		for _, l := range read(req) {
			for _, r := range l.Rows {
				switch {
				case r.Owner.PodUid == some.pod.uid:
					own++
				case r.Scope != pb.NodeLimitScope_NODE_LIMIT_SCOPE_NODE && !strings.HasPrefix(some.pod.dir(), "/sys/fs/cgroup"+strings.TrimSuffix(r.Owner.CgroupPath, "/")+"/"):
					others++
				}
			}
		}
		return own, others
	}
	want, _ := mine(&pb.ReadLimitsRequest{})
	own, others := mine(&pb.ReadLimitsRequest{PodUids: []string{some.pod.uid}})
	g.check(axis, "asked for one pod, its rows and nobody else's", own == want && own > 0 && others == 0, fmt.Sprintf("%d, 0", want), fmt.Sprintf("%d, %d", own, others))
}

// checkLimitNear arms triggers on the pod at its ceilings, which fire at once and
// once, and on the one that is short of them, which fires as it comes near.
func checkLimitNear(g *grader, axis string, rec *node.Recorder, full, some *limitPod, handed bool) {
	arm := func(p *limitPod, of pb.NodeLimitResource, percent uint32) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_LIMIT_NEAR, Scope: &pb.NodeTrigger_PodUid{PodUid: p.pod.uid},
			Limit: of, LimitPercent: percent, TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
		}})
	}
	var mu sync.Mutex
	fires, seen := map[uint64][]string{}, map[uint64]bool{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
			mu.Lock()
			defer mu.Unlock()
			if n := f.Event.GetLimitNear(); !seen[f.FireId] { // sent as it happens, and once it is ready
				seen[f.FireId] = true
				who := ""
				if f.Event.Owner.PodUid != full.pod.uid && f.Event.Owner.PodUid != some.pod.uid {
					who = " of another"
				}
				if pr := f.Event.Process; pr != nil {
					who += " " + pr.Comm
				}
				fires[f.TriggerId] = append(fires[f.TriggerId], limitSay(n.GetLimit())+who)
			}
			return nil
		})
	}()
	said := func(id uint64) string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(fires[id], ", ")
	}
	scan := func(id uint64) *pb.NodeLimitScan {
		for _, t := range rec.ListTriggers().Triggers {
			if t.TriggerId == id {
				return t.LimitScan
			}
		}
		return nil
	}
	// looks waits for so many looks that began after now.
	looks := func(id uint64, n int) {
		last := time.Now()
		for until := last.Add(30 * time.Second); n > 0 && time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if at := scan(id).GetTime().AsTime(); at.After(last) {
				last = at
				n--
			}
		}
		time.Sleep(100 * time.Millisecond) // the watcher's
	}
	type expected struct {
		name string
		of   pb.NodeLimitResource
		say  string
		id   uint64
	}
	at := []*expected{{name: "descriptors", of: pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PROCESS_FDS, say: "60/60 nodelimits"}}
	if handed {
		at = append(at, &expected{name: "tasks", of: pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CGROUP_PIDS, say: "6/6"})
	}
	for _, e := range []*expected{
		{name: "an accept queue", of: pb.NodeLimitResource_NODE_LIMIT_RESOURCE_ACCEPT_QUEUE, say: "5/5"},
		{name: "ports", of: pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PORTS, say: "10/10"},
	} {
		id, err := arm(full, e.of, 100)
		var no *node.Refusal
		if errors.As(err, &no) && no.Reason == "UNSUPPORTED_KERNEL" && strings.Contains(no.Detail, "tcp_diag") {
			g.skip(axis, "a trigger on "+e.name, no.Detail)
			continue
		}
		if err != nil {
			g.broken(axis, "arm on "+e.name, err)
			return
		}
		e.id = id
		at = append(at, e)
	}
	for _, e := range at {
		if e.id != 0 {
			continue
		}
		var err error
		if e.id, err = arm(full, e.of, 100); err != nil {
			g.broken(axis, "arm on "+e.name, err)
			return
		}
	}
	moving, err := arm(some, pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PROCESS_FDS, 90)
	if err != nil {
		g.broken(axis, "arm on the other pod", err)
		return
	}
	looks(moving, 3)
	for _, e := range at {
		g.check(axis, "a limit_near trigger on "+e.name+" at the ceiling fires, and once in three looks", said(e.id) == e.say, e.say, said(e.id))
	}
	g.check(axis, "one on a pod short of it does not", said(moving) == "" && scan(moving).GetNearest().GetLevel() == 25, "nothing, 25/100 the nearest",
		fmt.Sprintf("%q, %s the nearest", said(moving), limitSay(scan(moving).GetNearest())))
	for _, s := range []struct{ do, name, want string }{
		{"+", "  until it comes near", "95/100 nodelimits"},
		{"-", "  nothing as it goes away", "95/100 nodelimits"},
		{"+", "  and again as it is back", "95/100 nodelimits, 95/100 nodelimits"},
	} {
		_, err := io.WriteString(some.run.in, s.do)
		if _, err1 := some.run.line(); err != nil || err1 != nil {
			g.broken(axis, "move the level", errors.Join(err, err1))
			return
		}
		looks(moving, 3)
		g.check(axis, s.name, said(moving) == s.want, s.want, said(moving))
	}
}

// limitSay is a row's level of its ceiling, and why one is missing.
func limitSay(r *pb.NodeLimit) string {
	num := func(n *uint64) string {
		if n == nil {
			return "-"
		}
		return strconv.FormatUint(*n, 10)
	}
	if r == nil {
		return "no row"
	}
	return strings.TrimSpace(num(r.Level) + "/" + num(r.Ceiling) + " " + r.Unread)
}

func counter(r *pb.NodeLimit, name string) uint64 {
	for _, c := range r.GetCounters() {
		if c.Name == name {
			return c.Value
		}
	}
	return 0
}

// checkMachineLimits compares the machine's files and threads with what they read
// just after.
func checkMachineLimits(g *grader, axis string, all map[pb.NodeLimitResource]*pb.NodeLimitReading) {
	field := func(path string, n int) uint64 {
		b, _ := os.ReadFile(path)
		f := strings.FieldsFunc(string(b), func(r rune) bool { return strings.ContainsRune(" \t\n/", r) })
		if n >= len(f) {
			return 0
		}
		v, _ := strconv.ParseUint(f[n], 10, 64)
		return v
	}
	near := func(a, b uint64) bool { return max(a, b)-min(a, b) <= max(a, b)/5+64 }
	for _, c := range []struct {
		what           string
		of             pb.NodeLimitResource
		level, ceiling uint64
	}{
		{"the machine's open files", pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NODE_FILES, field("/proc/sys/fs/file-nr", 0), field("/proc/sys/fs/file-max", 0)},
		{"the machine's threads", pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NODE_THREADS, field("/proc/loadavg", 4), min(field("/proc/sys/kernel/threads-max", 0), field("/proc/sys/kernel/pid_max", 0))},
	} {
		l := all[c.of]
		var r *pb.NodeLimit
		if len(l.GetRows()) == 1 {
			r = l.Rows[0]
		}
		g.check(axis, c.what+", and who has the most", r != nil && near(r.GetLevel(), c.level) && r.GetCeiling() == c.ceiling && len(r.Consumers) > 0 && c.level > 0,
			fmt.Sprintf("about %d/%d, 1 consumer or more", c.level, c.ceiling), fmt.Sprintf("%s, %d consumers", limitSay(r), len(r.GetConsumers())))
	}
}

// checkNeighbours adds entries the kernel can throw away and ones it cannot, and
// compares with what `ip` lists in each namespace.
func checkNeighbours(g *grader, axis string, pods []*limitPod, read func() *pb.NodeLimitReading) {
	const from = "net.ipv6.neigh.default.gc_thresh3" // of lo, IPv4 has one entry for every address
	ipv6 := func(l *pb.NodeLimitReading) (node *pb.NodeLimit, own map[string]*pb.NodeLimit) {
		own = map[string]*pb.NodeLimit{}
		for _, r := range l.GetRows() {
			if r.CeilingFrom != from {
				continue
			}
			if r.Scope == pb.NodeLimitScope_NODE_LIMIT_SCOPE_NODE {
				node = r
			} else {
				own[r.Owner.PodUid] = r
			}
		}
		return node, own
	}
	before, _ := ipv6(read())
	want, listed := map[string]uint64{}, uint64(0)
	for i, p := range pods {
		for k := range p.stale + p.lasting {
			state := "stale"
			if k >= p.stale {
				state = "permanent"
			}
			if _, err := p.in("ip", "neigh", "add", fmt.Sprintf("fd00:231:%d::%d", i, k+1), "lladdr", "02:00:00:00:00:01", "dev", "lo", "nud", state); err != nil {
				g.broken(axis, "a neighbour", err)
				return
			}
		}
		out, err := p.in("ip", "-6", "neigh", "show", "nud", "all")
		if err != nil {
			g.broken(axis, "the neighbours", err)
			return
		}
		for line := range strings.Lines(out) {
			if !strings.Contains(line, "PERMANENT") {
				want[p.pod.uid]++
			}
		}
		if want[p.pod.uid] < uint64(p.stale) {
			g.broken(axis, "the neighbours", fmt.Errorf("%d of %d are there: %s", want[p.pod.uid], p.stale, out))
			return
		}
		listed += uint64(p.stale)
	}
	l := read()
	node, own := ipv6(l)
	_, err := os.Stat(fmt.Sprintf("/proc/%d/net/stat/ndisc_cache", pods[0].pid()))
	per := err == nil
	got, scope := map[string]uint64{}, "one table, the machine's"
	if per {
		scope = "a table in each network namespace"
		for uid, r := range own {
			got[uid] = r.GetLevel()
		}
	} else if node != nil {
		for _, c := range node.Consumers {
			got[c.Owner.PodUid] = c.Count
		}
	}
	a, b := pods[0].pod.uid, pods[1].pod.uid
	g.check(axis, "neighbours, without the permanent ones: "+scope, (node == nil) == per && want[a] == got[a] && want[b] == got[b] && len(l.GetGaps()) == 0,
		fmt.Sprintf("%d and %d", want[a], want[b]), fmt.Sprintf("%d and %d, node scope %v, gaps %q", got[a], got[b], node != nil, l.GetGaps()))
	if !per {
		grew := int64(node.GetLevel()) - int64(before.GetLevel())
		// The machine's own come and go meanwhile.
		g.check(axis, "  and the machine's level grew by them", grew >= int64(listed)-2 && grew <= int64(listed)+2,
			fmt.Sprintf("%d, within 2", listed), strconv.FormatInt(grew, 10))
	}
}

// checkConntrack has each pod's namespace track so many flows, and then fills one
// to the maximum, set low for as long as that takes.
func checkConntrack(g *grader, axis string, rec *node.Recorder, pods []*limitPod, read func() *pb.NodeLimitReading, say func(*pb.NodeLimitReading) string) {
	const what = "connections tracked, by network namespace"
	for _, p := range pods {
		_, err := p.in("nft", "add table ip ptop; add chain ip ptop out { type filter hook output priority 0; }; add rule ip ptop out ct state new accept")
		if err != nil {
			if _, err1 := p.in("iptables", "-w", "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "NEW", "-j", "ACCEPT"); err1 != nil {
				g.skip(axis, what, "no rule here has the kernel track: "+errors.Join(err, err1).Error())
				return
			}
		}
	}
	flows := func(p *limitPod, from, n int) error {
		return inNetnsOf(p.pid(), func() error {
			fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			for i := range n {
				to := netip.AddrFrom4([4]byte{127, 1, byte((from + i) >> 8), byte(from + i)})
				// The last ones find the table full, and are refused.
				if err := unix.Sendto(fd, []byte{0}, 0, &unix.SockaddrInet4{Port: 9, Addr: to.As4()}); err != nil && err != unix.EPERM && err != unix.ECONNREFUSED && err != unix.ENOBUFS {
					return err
				}
			}
			return nil
		})
	}
	for _, p := range pods {
		if err := flows(p, 0, p.flows); err != nil {
			g.broken(axis, "a pod's flows", err)
			return
		}
	}
	const setting = "/proc/sys/net/netfilter/nf_conntrack_max"
	was, err := os.ReadFile(setting)
	if err != nil {
		g.broken(axis, "the maximum", err)
		return
	}
	most := strings.TrimSpace(string(was))
	l := read()
	want := fmt.Sprintf("%d/%s | %d/%s", pods[0].flows, most, pods[1].flows, most)
	g.check(axis, what, say(l) == want && len(l.GetGaps()) == 0, want, fmt.Sprintf("%s, gaps %q", say(l), l.GetGaps()))

	const atMost = "  at the maximum, and what it cost"
	busiest := uint64(0)
	for _, r := range l.GetRows() {
		busiest = max(busiest, r.GetLevel())
	}
	// The hook waits for the module the rule above loaded.
	full := func(from time.Time, uids ...string) (*pb.SummarizeResponse, []*pb.NodeKindCount) {
		s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: uids})
		if err != nil || len(s.Workloads) != len(uids) {
			return nil, []*pb.NodeKindCount{{}, {}}
		}
		var out []*pb.NodeKindCount
		for _, w := range s.Workloads {
			out = append(out, failCount(w, pb.NodeEventKind_NODE_EVENT_KIND_CONNTRACK_FULL))
		}
		return s, out
	}
	for range 50 {
		if _, c := full(time.Now(), pods[0].pod.uid); c[0].Count != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	nextInterval()
	began := time.Now()
	low := 3*busiest + 100
	if n, err := strconv.ParseUint(most, 10, 64); err != nil || low >= n || low > 5000 {
		g.skip(axis, atMost, fmt.Sprintf("the machine tracks %d of %s: the maximum is left alone", busiest, most))
		return
	}
	if err := os.WriteFile(setting, []byte(strconv.FormatUint(low, 10)), 0); err != nil {
		g.skip(axis, atMost, err.Error())
		return
	}
	err = flows(pods[0], pods[0].flows, int(low)+50)
	l = read()
	err = errors.Join(err, os.WriteFile(setting, []byte(most), 0))
	if err != nil {
		g.broken(axis, "fill the table", err)
		return
	}
	for _, r := range l.GetRows() {
		if r.Owner.PodUid != pods[0].pod.uid {
			continue
		}
		cost := counter(r, "drop") + counter(r, "early_drop")
		g.check(axis, atMost, r.GetCeiling() == low && r.GetLevel() >= low*9/10 && r.GetLevel() <= low+1 && cost > 0,
			fmt.Sprintf("about %d/%d, 1 dropped or more", low, low), fmt.Sprintf("%s, %d dropped or thrown out early, of the counters %v, gaps %q", limitSay(r), cost, r.Counters, l.Gaps))
		time.Sleep(10 * time.Millisecond)
		s, c := full(began, pods[0].pod.uid, pods[1].pod.uid)
		g.check(axis, "  each time it was full, of the pod whose table it was, and none of the other's", failIs(s, c[0], cost) && failIs(s, c[1], 0),
			fmt.Sprintf("%d, 0", cost), failSay(c[0])+", "+failSay(c[1]))
		return
	}
	g.check(axis, atMost, false, "a row", "none")
}
