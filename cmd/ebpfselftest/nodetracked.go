//go:build linux && ebpf

package main

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodetracked: who has the connections the machine tracks (#231) ───
//
// The machine tracks what goes through its own network namespace. Two pods with one of
// their own are behind it, a third is in it, and a fourth namespace has no process: a
// host that is not on the machine. Each has another number of connections, so one
// told as another's shows.

//go:embed testdata/nodetracked.c
var nodeTrackedSource []byte

const (
	trService = "198.18.231.100" // no interface has it: a rule makes it the machine's

	trToService, trToHost = 60, 20 // the first pod's
	trSecond              = 50
	trServed, trOpened    = 40, 25 // the third's: from elsewhere, and to it
	trHostIn, trHostOut   = 10, 12 // the machine's own, UDP
)

func checkNodeTracked(g *grader, _ int) {
	const axis, what = "nodetracked", "who has the connections the machine tracks"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, what, "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodetracked-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodetracked", nodeTrackedSource, []string{"-O1"})
	if err != nil {
		broken("building the pod's program", err)
		return
	}

	const table = "ptop_nodetracked"
	_ = exec.Command("modprobe", "veth").Run()
	rules := fmt.Sprintf(`add table ip %[1]s
add chain ip %[1]s pre { type nat hook prerouting priority -100; }
add rule ip %[1]s pre ip daddr %[2]s udp dport 53 dnat to 198.18.231.1:5353
add chain ip %[1]s out { type filter hook output priority 0; }
add rule ip %[1]s out ct state new accept
`, table, trService)
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(rules)
	if out, err := nft.CombinedOutput(); err != nil {
		g.skip(axis, what, "no rule here has the kernel track: "+strings.TrimSpace(string(out)+" "+err.Error()))
		return
	}
	defer exec.Command("nft", "delete", "table", "ip", table).Run()

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodetracked-%d", os.Getpid())
	defer removeCgroups(base)
	var pods [3]nodePod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0231-4b10-8c4e-e0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0231cb%02d", i), 8)}
		defer pods[i].rmdir()
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
	}

	// A namespace each, behind a veth pair: the pods' have a process, the last none.
	var ns [3]*os.File
	for i := range 2 {
		run, err := startIn(pods[i], "unshare", "-n", "sh", "-c", "ip link set lo up && echo ready && read x")
		if err != nil {
			broken("a pod", err)
			return
		}
		defer run.stop()
		if ns[i], err = os.Open(fmt.Sprintf("/proc/%d/ns/net", run.cmd.Process.Pid)); err != nil {
			broken("a pod's network namespace", err)
			return
		}
		defer ns[i].Close()
	}
	if ns[2], err = emptyNetns(); err != nil {
		broken("a network namespace", err)
		return
	}
	defer ns[2].Close()
	for i, f := range ns {
		dev := fmt.Sprintf("ptoptr%d", i)
		host, peer := fmt.Sprintf("198.18.231.%d", 4*i+1), fmt.Sprintf("198.18.231.%d", 4*i+2)
		defer exec.Command("ip", "link", "del", dev).Run()
		for _, line := range []string{
			"ip link add " + dev + " type veth peer name eth0 netns /proc/self/fd/3",
			"ip addr add " + host + "/30 dev " + dev,
			"ip link set " + dev + " up",
			"nsenter --net=/proc/self/fd/3 ip addr add " + peer + "/30 dev eth0",
			"nsenter --net=/proc/self/fd/3 ip link set eth0 up",
			"nsenter --net=/proc/self/fd/3 ip route add default via " + host,
		} {
			args := strings.Fields(line)
			cmd := exec.Command(args[0], args[1:]...)
			cmd.ExtraFiles = []*os.File{f}
			if out, err := cmd.CombinedOutput(); err != nil {
				broken("a veth pair", fmt.Errorf("%s: %w: %s", line, err, out))
				return
			}
		}
	}

	var kept []int
	defer func() {
		for _, fd := range kept {
			_ = unix.Close(fd)
		}
	}()
	// Each datagram is from a port of its own, and so a connection.
	send := func(n int, to string, port int) func() error {
		return func() error {
			for range n {
				fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					return err
				}
				kept = append(kept, fd)
				if err := unix.Sendto(fd, []byte{0}, 0, inet4(to, port)); err != nil {
					return err
				}
			}
			return nil
		}
	}
	const outside, gateway = "198.18.231.10", "198.18.231.9"
	if err := inNetns(ns[2], func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		kept = append(kept, fd)
		return errors.Join(unix.Bind(fd, inet4(outside, 7001)), unix.Listen(fd, 512))
	}); err != nil {
		broken("a listener elsewhere", err)
		return
	}
	third, err := startIn(pods[2], bin, gateway, "7000", outside, "7001", fmt.Sprint(trOpened))
	if err != nil {
		broken("the pod in the machine's network namespace", err)
		return
	}
	defer third.stop()

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()

	_, err = fmt.Fprintln(third.in)
	line, err1 := third.line()
	if err = errors.Join(err, err1); err == nil && line != "done" {
		err = errors.New(line)
	}
	err = errors.Join(err,
		inNetns(ns[0], send(trToService, trService, 53)),
		inNetns(ns[0], send(trToHost, "198.18.231.1", 9)),
		inNetns(ns[1], send(trSecond, "198.18.231.5", 9)),
		inNetns(ns[2], send(trHostIn, gateway, 9)),
		send(trHostOut, outside, 9)(),
		inNetns(ns[2], func() error {
			for range trServed {
				fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					return err
				}
				kept = append(kept, fd)
				if err := unix.Connect(fd, inet4(gateway, 7000)); err != nil {
					return err
				}
			}
			return nil
		}))
	if err != nil {
		broken("the connections", err)
		return
	}

	r, err := rec.ReadLimits(context.Background(), &pb.ReadLimitsRequest{Resources: []pb.NodeLimitResource{pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CONNTRACK}, Top: 100})
	if err != nil {
		broken("read the limits", err)
		return
	}
	// The kernel's count has the connections that have run out too, until it gets round to
	// them, up to a minute later. A listing leaves those out and throws them away.
	left, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	count, err1 := strconv.ParseUint(strings.TrimSpace(string(left)), 10, 64)
	if err := errors.Join(err, err1); err != nil {
		broken("the kernel's count", err)
		return
	}
	reading := r.Readings[0]
	var row *pb.NodeLimit
	for _, l := range reading.Rows {
		if l.Owner.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_NODE {
			row = l
		}
	}
	say := func(c *pb.NodeLimitConsumer) string {
		if c == nil {
			return "not told"
		}
		return fmt.Sprintf("%d, opened %d, %s %d", c.Count, c.GetOpened(), c.Remote, c.RemoteCount)
	}
	of := func(match func(*pb.NodeOwner) bool) *pb.NodeLimitConsumer {
		for _, c := range row.GetConsumers() {
			if match(c.Owner) {
				return c
			}
		}
		return nil
	}
	var all []string
	for _, c := range row.GetConsumers() {
		all = append(all, cmp.Or(c.Owner.PodUid, c.Owner.CgroupPath, c.Owner.Attribution.String())+": "+say(c))
	}
	context := fmt.Sprintf(" (all: %q, gaps %q)", all, reading.Gaps)
	for i, c := range []struct{ what, want string }{
		{"a pod's connections, by the address it asked for and not the one it got", fmt.Sprintf("%d, opened %d, %s:53/udp %d", trToService+trToHost, trToService+trToHost, trService, trToService)},
		{"  another pod's", fmt.Sprintf("%d, opened %d, 198.18.231.5:9/udp %d", trSecond, trSecond, trSecond)},
		{"  a pod's in the machine's network namespace, by its sockets: opened to it and by it", fmt.Sprintf("%d, opened %d, %s:7001/tcp %d", trServed+trOpened, trOpened, outside, trOpened)},
	} {
		got := say(of(func(o *pb.NodeOwner) bool { return o.PodUid == pods[i].uid }))
		g.check(axis, c.what, got == c.want, c.want, got+context)
	}
	// Others on the machine have connections too.
	c := of(func(o *pb.NodeOwner) bool { return o.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_NODE })
	in := c.GetCount() - c.GetOpened()
	g.check(axis, "  and what no process can be told of, as the machine's", in >= trHostIn && in < trHostIn+trServed && c.GetOpened() >= trHostOut,
		fmt.Sprintf("%d or more to it, and %d or more it opened", trHostIn, trHostOut), say(c)+context)
	total := row.GetOtherConsumers()
	for _, c := range row.GetConsumers() {
		total += c.Count
	}
	g.check(axis, "  which are all there are", len(reading.Gaps) == 0 && total+20 >= count && total <= count+20,
		fmt.Sprintf("about %d, of the level's %d", count, row.GetLevel()), fmt.Sprint(total)+context)
}

func inet4(ip string, port int) *unix.SockaddrInet4 {
	a := &unix.SockaddrInet4{Port: port}
	_, _ = fmt.Sscanf(ip, "%d.%d.%d.%d", &a.Addr[0], &a.Addr[1], &a.Addr[2], &a.Addr[3])
	return a
}

// emptyNetns is a network namespace that no process is in.
func emptyNetns() (f *os.File, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // and never unlocked
		if err = unix.Unshare(unix.CLONE_NEWNET); err == nil {
			f, err = os.Open("/proc/thread-self/ns/net")
		}
	}()
	<-done
	return f, err
}

func inNetns(ns *os.File, f func() error) error {
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // and never unlocked
		err := unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
		if err == nil {
			err = f()
		}
		done <- err
	}()
	return <-done
}
