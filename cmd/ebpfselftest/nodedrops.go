//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodedrops: the packets the kernel threw away, by pod (#232) ────────────
//
// Two pods, each with a network namespace and a veth pair to the machine. What one
// sends the other goes through the machine, where a rule drops it: there it has no
// socket, and is the sender's by its address. One with an address nobody here has is
// whose it was for.

//go:embed testdata/nodedrops.c
var nodeDropsSource []byte

const (
	drClosed = 11 // to a port nobody has open, within the pod
	drFull   = 200
	drOutput = 13 // that a rule of the pod's own drops on their way out
	drSent   = 17 // that a rule of the machine's drops, from the first pod to the second
	drFrom   = 19 // the same, from an address of nobody's
	drToHost = 23 // and to the machine itself
	drConns  = 200
	drScan   = 5000
	drFlood  = 40000

	drTable = "ptop_drops"
)

func checkNodeDrops(g *grader, _ int) {
	const axis = "nodedrops"
	const drop, freed = pb.NodeEventKind_NODE_EVENT_KIND_PACKET_DROP, pb.NodeEventKind_NODE_EVENT_KIND_PACKET_FREED
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "dropped packets by pod", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodedrops-")
	if err != nil {
		broken("a directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodedrops", nodeDropsSource, []string{"-O1"})
	if err != nil {
		broken("build the pods' program", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-drops-%d", os.Getpid())
	defer removeCgroups(base)
	var pods [2]nodePod
	var runs [2]*runningPod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0232-4b11-8c4e-d0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0232cb0%d", i), 8)}
		defer pods[i].rmdir()
		if err := pods[i].mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		run, err := startIn(pods[i], "unshare", "-n", "sh", "-c", "ip link set lo up && exec "+bin)
		if err != nil {
			broken("a pod", err)
			return
		}
		defer run.stop()
		runs[i] = run
	}
	tell := func(pod int, format string, args ...any) (n int, ok bool) {
		what := fmt.Sprintf(format, args...)
		var errno int
		_, err := fmt.Fprintln(runs[pod].in, what)
		var said string
		if err == nil {
			said, err = runs[pod].line()
		}
		if err == nil {
			_, err = fmt.Sscanf(said, "%d %d", &n, &errno)
		}
		if err == nil && n < 0 {
			err = fmt.Errorf("it said %q", said)
		}
		if err != nil {
			broken(what, err)
		}
		return n, err == nil
	}
	in := func(pod int, args ...string) []string {
		return append([]string{"nsenter", "-t", fmt.Sprint(runs[pod].cmd.Process.Pid), "-n"}, args...)
	}

	why := ""
	_ = exec.Command("modprobe", "veth").Run()
	for i := range pods {
		dev := fmt.Sprintf("ptopdr%d", i)
		defer exec.Command("ip", "link", "del", dev).Run()
		out, err := exec.Command("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", fmt.Sprint(runs[i].cmd.Process.Pid)).CombinedOutput()
		if err != nil {
			if !strings.Contains(string(out), "Unknown device type") {
				broken("a veth pair", fmt.Errorf("%w: %s", err, out))
				return
			}
			why = "this kernel has no veth"
			break
		}
		host, pod := fmt.Sprintf("198.18.232.%d", 4*i+1), fmt.Sprintf("198.18.232.%d", 4*i+2)
		// Without IPv6, whose own multicasts are dropped too.
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/disable_ipv6", []byte("1"), 0)
		for _, c := range [][]string{
			{"ip", "addr", "add", host + "/30", "dev", dev},
			{"ip", "link", "set", dev, "up"},
			in(i, "sh", "-c", "[ ! -e /proc/sys/net/ipv6/conf/eth0 ] || echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6"),
			in(i, "ip", "addr", "add", pod+"/30", "dev", "eth0"),
			in(i, "ip", "link", "set", "eth0", "up"),
			in(i, "ip", "route", "add", "default", "via", host),
		} {
			if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
				broken(strings.Join(c, " "), fmt.Errorf("%w: %s", err, out))
				return
			}
		}
	}
	if why == "" {
		// Before a route is looked for: the machine need not be a router.
		for _, c := range [][]string{
			{"nft", fmt.Sprintf("add table ip %s; add chain ip %[1]s c { type filter hook prerouting priority -300; }; add rule ip %[1]s c iifname \"ptopdr*\" udp dport 7202 drop", drTable)},
			in(0, "nft", fmt.Sprintf("add table ip %s; add chain ip %[1]s c { type filter hook output priority 0; }; add rule ip %[1]s c udp dport 7201 drop", drTable)),
		} {
			if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
				why = fmt.Sprintf("no nft rule can be made: %s", strings.SplitN(string(out)+err.Error(), "\n", 2)[0])
				break
			}
		}
		defer exec.Command("nft", "delete", "table", "ip", drTable).Run()
	}
	if why != "" {
		g.skip(axis, "packets a rule drops, in the pod and on their way through the machine", why)
	}

	undo := bpf.NodeDropFullForSelftest(1 << 20)
	defer func() { undo() }()
	watch := node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}}
	rec, err := node.Start(watch)
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer func() { rec.Close() }()
	ask := func(from time.Time, uids ...string) *pb.SummarizeResponse {
		time.Sleep(20 * time.Millisecond)
		s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now()), PodUids: uids})
		if err != nil {
			broken("a summary", err)
			return nil
		}
		return s
	}

	format, err := dropFormat()
	if err != nil {
		broken("the kernel's event", err)
		return
	}
	arm := func(pod int, reason string) (uint64, error) {
		return rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_PACKET_DROP, Scope: &pb.NodeTrigger_PodUid{PodUid: pods[pod].uid}, DropReason: reason,
			TtlSeconds: 600, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0), MaxFires: 100,
		}})
	}
	refusal := func(err error) string {
		var no *node.Refusal
		if errors.As(err, &no) {
			return no.Reason
		}
		return fmt.Sprint(err)
	}
	any0, armErr := arm(0, "")
	closed, _ := arm(0, "no_socket")
	rule, _ := arm(0, "netfilter_drop")
	any1, _ := arm(1, "")
	_, misspelt := arm(0, "netfilter_dorp")
	nextInterval()
	from, spent := time.Now(), ownCPU()
	if _, ok := tell(0, "to 127.0.0.1 7200 1 %d", drClosed); !ok {
		return
	}
	missed, ok := tell(0, "full 7203 %d", drFull)
	if !ok {
		return
	}
	if _, ok := tell(1, "connections 7204 %d", drConns); !ok {
		return
	}
	pod := uint64(drClosed + missed)
	reason := "socket_rcvbuff"
	if why == "" {
		for _, c := range []string{
			fmt.Sprintf("to 198.18.232.6 7201 1 %d", drOutput),
			fmt.Sprintf("to 198.18.232.6 7202 1 %d", drSent),
		} {
			if _, ok := tell(0, "%s", c); !ok {
				return
			}
		}
		if _, ok := tell(1, "spoof 203.0.113.9 198.18.232.2 7202 %d", drFrom); !ok {
			return
		}
		if _, ok := tell(1, "spoof 203.0.113.9 198.18.232.5 7202 %d", drToHost); !ok {
			return
		}
		pod += drOutput + drSent + drFrom
	}
	s := ask(from, pods[0].uid, pods[1].uid)
	if s == nil {
		return
	}
	spent = ownCPU() - spent
	mine, theirs := failCount(s.Workloads[0], drop), failCount(s.Workloads[1], drop)
	if mine.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL {
		g.check(axis, "a kernel that gives no reason is said to give none, and no count is made of it",
			!strings.Contains(format, " reason;") && mine.Count == nil && mine.AtLeast == nil && strings.Contains(rec.Probe().Detail, "skb/kfree_skb"),
			"UNSUPPORTED_KERNEL, where its event has no reason", failSay(mine)+", of "+format)
		g.check(axis, "  nor is a trigger armed on what it cannot tell", refusal(armErr) == "UNSUPPORTED_KERNEL", "UNSUPPORTED_KERNEL", refusal(armErr))
		return
	}

	// Reading the kernel's symbols for the function's name takes twice this.
	g.check(axis, "ptop's own CPU for it all, the names of new functions with it", spent < 100*time.Millisecond, "under 100ms", spent.String())

	var events []*pb.NodeEvent
	err = rec.Dump(context.Background(), &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{drop, freed}}, func(r *pb.DumpResponse) error {
		if ev := r.GetEvent(); ev != nil {
			events = append(events, ev)
		}
		return nil
	})
	if err != nil {
		broken("a dump", err)
		return
	}
	// say is the events of one port, each by whose it is, and the count of them all.
	type seen struct {
		n                                 uint64
		whose, reason, function, ends, by string
	}
	ofPort := func(kind pb.NodeEventKind, port uint32, to string) (out seen) {
		for _, ev := range events {
			d := ev.GetPacketDrop()
			if ev.Kind != kind || d.Port != port || to != "" && d.To != to {
				continue
			}
			out.n += ev.Counted.Count
			out.whose = ev.Owner.Attribution.String()[len("NODE_ATTRIBUTION_"):]
			for i, p := range pods {
				if ev.Owner.PodUid == p.uid {
					out.whose = fmt.Sprintf("pod %d", i)
				}
			}
			if ev.Owner.ContainerId != "" {
				out.whose += "'s container"
			}
			out.reason, out.function, out.ends = d.Reason, d.Function, fmt.Sprintf("%s %s>%s", d.Protocol, d.From, d.To)
			out.by = map[bool]string{true: "in", false: "out"}[d.Received]
		}
		return out
	}
	is := func(what string, port uint32, to string, want seen, function func(string) bool) {
		got := ofPort(drop, port, to)
		named := function(got.function)
		if want.function = "a fitting function"; named {
			want.function = got.function
		}
		g.check(axis, what, got == want, fmt.Sprintf("%+v", want), fmt.Sprintf("%+v", got))
	}
	udp := func(f string) bool { return strings.Contains(f, "udp") }
	nft := func(f string) bool { return strings.Contains(f, "nft") || strings.Contains(f, "nf_") }
	is("datagrams to a port of the pod's that nobody has open, by the kernel's reason, the pod's by its network namespace", 7200, "",
		seen{drClosed, "pod 0", "no_socket", "", "udp 127.0.0.1>127.0.0.1", "in"}, udp)

	// The kernel gave this one no reason before 5.18, and then it is no drop here.
	if got := ofPort(drop, 7203, ""); got.n == 0 && before518() {
		var others uint64
		for _, r := range mine.Rows {
			if r.GetPacketDrop().GetReason() == reason {
				others += r.Count
			}
		}
		free := failCount(s.Workloads[0], freed)
		pod -= uint64(missed)
		g.check(axis, "datagrams a reader had no room for, which this kernel gives no reason for, are told as that and as no drop",
			others == 0 && free.GetAtLeast()+free.GetCount() >= uint64(missed), fmt.Sprintf("at least %d of PACKET_FREED", missed), failSay(free))
	} else {
		whose := "pod 0's container"
		if !strings.Contains(format, " rx_sk;") {
			whose = "pod 0"
		}
		is("datagrams a reader had no room for, as many as it missed", 7203, "",
			seen{uint64(missed), whose, reason, "", "udp 127.0.0.1>127.0.0.1", "in"}, udp)
	}
	if why == "" {
		is("those a rule in the pod drops on their way out, of the container by the socket", 7201, "",
			seen{drOutput, "pod 0's container", "netfilter_drop", "", "udp 198.18.232.2>198.18.232.6", "out"}, nft)
		is("those a rule of the machine drops between two pods, of the one that sent them", 7202, "198.18.232.6",
			seen{drSent, "pod 0", "netfilter_drop", "", "udp 198.18.232.2>198.18.232.6", "in"}, nft)
		is("those from an address of nobody's here, of the pod they were for", 7202, "198.18.232.2",
			seen{drFrom, "pod 0", "netfilter_drop", "", "udp 203.0.113.9>198.18.232.2", "in"}, nft)
		is("  and of the machine, where they were for it", 7202, "198.18.232.5",
			seen{drToHost, "HOST", "netfilter_drop", "", "udp 203.0.113.9>198.18.232.5", "in"}, nft)
	}
	g.check(axis, "the pod's count is of them all", failIs(s, mine, pod), fmt.Sprint(pod), failSay(mine)+dropRows(mine))
	free := failCount(s.Workloads[1], freed)
	g.check(axis, "a pod whose 200 connections all worked has none", failIs(s, theirs, 0), "0", failSay(theirs)+dropRows(theirs))
	causes := true
	for _, r := range free.Rows {
		d := r.GetPacketDrop()
		causes = causes && (d.Reason == "queue_purge" || d.Reason == "not_specified")
	}
	g.check(axis, "  what the kernel let go of as they closed is told apart, with no cause", causes && free.GetCount()+free.GetAtLeast() >= drConns,
		fmt.Sprintf("at least %d", drConns), failSay(free)+dropRows(free))

	// What is counted is held against the triggers once a second.
	time.Sleep(time.Until(from.Add(2500 * time.Millisecond)))
	fires := map[uint64]uint32{}
	for _, t := range rec.ListTriggers().Triggers {
		fires[t.TriggerId] = t.Fires
	}
	g.check(axis, "a trigger on the pod's drops fires, and one on their reason; one on a rule's only where there was a rule, and the other pod's does not",
		armErr == nil && fires[any0] > 0 && fires[closed] > 0 && (fires[rule] > 0) == (why == "") && fires[any1] == 0,
		fmt.Sprintf("1 or more, 1 or more, %v, 0", map[bool]string{true: "1 or more", false: "0"}[why == ""]),
		fmt.Sprintf("%d, %d, %d, %d (%v)", fires[any0], fires[closed], fires[rule], fires[any1], armErr))
	g.check(axis, "  and one on a reason the kernel does not have is refused", refusal(misspelt) == "INVALID_PARAMETER", "INVALID_PARAMETER", refusal(misspelt))

	// More addresses than there is room for.
	nextInterval()
	from = time.Now()
	if _, ok := tell(1, "to 127.0.0.1 10000 %d 1", drScan); !ok {
		return
	}
	if s = ask(from, pods[1].uid); s == nil {
		return
	}
	scan := failCount(s.Workloads[0], drop)
	omitted := false
	_ = rec.Dump(context.Background(), &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{drop}}, func(r *pb.DumpResponse) error {
		d := r.GetEvent().GetPacketDrop()
		omitted = omitted || d.GetEndsOmitted() && d.From == "" && d.Reason == "no_socket"
		return nil
	})
	g.check(axis, "5,000 ports are counted whole, those past the room without their addresses", failIs(s, scan, drScan) && omitted, "5000, some with none", fmt.Sprintf("%s, %v", failSay(scan), omitted))

	// A flood, looked at in part.
	rec.Close()
	undo()
	undo = bpf.NodeDropFullForSelftest(16)
	if rec, err = node.Start(watch); err != nil {
		broken("start the recorder again", err)
		return
	}
	nextInterval()
	from = time.Now()
	if _, ok := tell(1, "to 127.0.0.1 7200 1 %d", drFlood); !ok {
		return
	}
	if s = ask(from, pods[1].uid); s == nil {
		return
	}
	flood := failCount(s.Workloads[0], drop)
	off := float64(flood.GetEstimated())/drFlood - 1
	g.check(axis, "a flood is counted in part, and said to be, with how many that stands for",
		flood.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_SAMPLED && flood.GetAtLeast() < drFlood/4 && off > -0.15 && off < 0.15,
		fmt.Sprintf("SAMPLED, %d within 15%%", drFlood), fmt.Sprintf("%s, %d", failSay(flood), flood.GetEstimated()))

	// No room at all.
	rec.Close()
	undo()
	undo = bpf.NodeDropFullForSelftest(1 << 20)
	defer bpf.NodeDropRowsForSelftest(1)()
	if rec, err = node.Start(watch); err != nil {
		broken("start the recorder once more", err)
		return
	}
	nextInterval()
	from = time.Now()
	for _, c := range []string{"to 127.0.0.1 7200 1 5", "full 7203 200"} {
		if _, ok := tell(1, "%s", c); !ok {
			return
		}
	}
	if _, ok := tell(0, "to 127.0.0.1 7200 1 5"); !ok {
		return
	}
	time.Sleep(1500 * time.Millisecond)
	if s = ask(from, pods[0].uid); s == nil {
		return
	}
	none := failCount(s.Workloads[0], drop)
	g.check(axis, "with no room for a row, the count is withheld as lost", none.Count == nil && none.Absence == pb.NodeCountAbsence_NODE_COUNT_ABSENCE_LOST, "LOST", failSay(none))
}

func dropRows(c *pb.NodeKindCount) string {
	var out []string
	for _, r := range c.Rows {
		d := r.GetPacketDrop()
		out = append(out, fmt.Sprintf("%s %s %s ×%d", d.GetProtocol(), d.GetReason(), d.GetFunction(), r.Count))
	}
	slices.Sort(out)
	return ": " + strings.Join(out, ", ")
}

// dropFormat is the fields of the kernel's own event.
func dropFormat() (string, error) {
	var out []string
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(root + "/events/skb/kfree_skb/format")
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(b)) {
			if f, ok := strings.CutPrefix(line, "\tfield:"); ok && !strings.Contains(f, "common_") {
				out = append(out, strings.SplitAfterN(f, ";", 2)[0])
			}
		}
		return strings.Join(out, " "), nil
	}
	return "", errors.New("tracefs has no format of skb/kfree_skb")
}

func before518() bool {
	var u unix.Utsname
	var major, minor int
	_ = unix.Uname(&u)
	_, _ = fmt.Sscanf(unix.ByteSliceToString(u.Release[:]), "%d.%d", &major, &minor)
	return major < 5 || major == 5 && minor < 18
}
