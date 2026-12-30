//go:build linux && ebpf

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── drops: a target's packets that the kernel threw away (#232) ────────────
//
// Two processes in one network namespace: the target, and another whose packets are not
// the target's. The namespace has a veth pair to the machine, where a rule drops what the
// two send: there a packet has no socket, and only its addresses.

const (
	tdClosed    = 11 // the target's datagrams to a port nobody has open
	tdRefused   = 7  // its connections to one
	tdFull      = 200
	tdOutput    = 13 // that a rule in the namespace drops on their way out
	tdMachine   = 17 // that one of the machine's drops
	tdOther     = 5  // what the other process does of each
	tdSix       = 9
	tdConns     = 200
	tdFlood     = 40000
	tdHost      = "198.18.233.1"
	tdPod       = "198.18.233.2"
	tdDev       = "ptoptd0"
	tdTable     = "ptop_target_drops"
	tdNoReasons = "needs a kernel that gives a reason"
)

func checkDrops(g *grader, _ int) {
	const axis = "drops"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "a target's dropped packets", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-drops-")
	if err != nil {
		broken("a directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodedrops", nodeDropsSource, []string{"-O1"})
	if err != nil {
		broken("build the target", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-target-drops-%d", os.Getpid())
	defer removeCgroups(base)
	const target, other = 0, 1
	var pods [2]nodePod
	var runs [2]*runningPod
	for i := range pods {
		pods[i] = nodePod{base: base, uid: fmt.Sprintf("%08x-0232-4b11-8c4e-e0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0232cc0%d", i), 8)}
		defer pods[i].rmdir()
		if err := pods[i].mkdir(); err != nil {
			broken("the cgroups", err)
			return
		}
		cmd := []string{"unshare", "-n", "sh", "-c", "ip link set lo up && exec " + bin}
		if i == other {
			cmd = []string{"nsenter", "-t", fmt.Sprint(runs[target].cmd.Process.Pid), "-n", bin}
		}
		if runs[i], err = startIn(pods[i], cmd[0], cmd[1:]...); err != nil {
			broken("a process", err)
			return
		}
		defer runs[i].stop()
	}
	pid := runs[target].cmd.Process.Pid
	tell := func(who int, format string, args ...any) (n int, ok bool) {
		what := fmt.Sprintf(format, args...)
		var errno int
		_, err := fmt.Fprintln(runs[who].in, what)
		var said string
		if err == nil {
			said, err = runs[who].line()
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
	type step struct {
		who  int
		what string
	}
	all := func(steps ...step) bool {
		for _, s := range steps {
			if _, ok := tell(s.who, "%s", s.what); !ok {
				return false
			}
		}
		return true
	}
	inside := func(args ...string) *exec.Cmd {
		return exec.Command("nsenter", append([]string{"-t", fmt.Sprint(pid), "-n"}, args...)...)
	}

	// The rules, each with a counter of its own.
	noVeth, noRules := "", ""
	_ = exec.Command("modprobe", "veth").Run()
	defer exec.Command("ip", "link", "del", tdDev).Run()
	if out, err := exec.Command("ip", "link", "add", tdDev, "type", "veth", "peer", "name", "eth0", "netns", fmt.Sprint(pid)).CombinedOutput(); err != nil {
		if !strings.Contains(string(out), "Unknown device type") {
			broken("a veth pair", fmt.Errorf("%w: %s", err, out))
			return
		}
		noVeth = "this kernel has no veth"
	} else {
		_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+tdDev+"/disable_ipv6", []byte("1"), 0)
		for _, c := range []*exec.Cmd{
			exec.Command("ip", "addr", "add", tdHost+"/30", "dev", tdDev), exec.Command("ip", "link", "set", tdDev, "up"),
			inside("sh", "-c", "[ ! -e /proc/sys/net/ipv6/conf/eth0 ] || echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6"),
			inside("ip", "addr", "add", tdPod+"/30", "dev", "eth0"), inside("ip", "link", "set", "eth0", "up"),
		} {
			if out, err := c.CombinedOutput(); err != nil {
				broken(strings.Join(c.Args, " "), fmt.Errorf("%w: %s", err, out))
				return
			}
		}
	}
	defer exec.Command("nft", "delete", "table", "ip", tdTable).Run()
	rules := func(run func(...string) *exec.Cmd, hook string, match ...string) {
		if noRules != "" {
			return
		}
		script := fmt.Sprintf("add table ip %s; add chain ip %[1]s %s { type filter hook %[2]s priority -10; }", tdTable, hook)
		for _, m := range match {
			script += fmt.Sprintf("; add rule ip %s %s %s counter drop", tdTable, hook, m)
		}
		if out, err := run("nft", script).CombinedOutput(); err != nil {
			noRules = fmt.Sprintf("no nft rule can be made: %s", strings.SplitN(string(out)+err.Error(), "\n", 2)[0])
		}
	}
	machine := func(args ...string) *exec.Cmd { return exec.Command(args[0], args[1:]...) }
	rules(inside, "output", "udp dport 7401")
	rules(inside, "input", "tcp dport 7410", "tcp dport 7412")
	if noVeth == "" {
		rules(machine, "prerouting", "iifname "+tdDev+" udp dport 7402")
	}
	if why := noVeth + noRules; why != "" {
		g.skip(axis, "packets a rule drops, in the target's network namespace and in the machine's", why)
	}
	// counted is a rule's own count, of the packets to a port.
	counted := func(field string, port int) uint64 {
		out, err := inside("nft", "-j", "list", "table", "ip", tdTable).Output()
		var doc struct {
			Nftables []struct {
				Rule struct {
					Expr []struct {
						Match *struct {
							Left  struct{ Payload struct{ Field string } }
							Right json.RawMessage
						}
						Counter *struct{ Packets uint64 }
					}
				}
			}
		}
		if err == nil {
			err = json.Unmarshal(out, &doc)
		}
		if err != nil {
			broken("the rules' counters", err)
		}
		for _, o := range doc.Nftables {
			hit := false
			for _, e := range o.Rule.Expr {
				hit = hit || e.Match != nil && e.Match.Left.Payload.Field == field && string(e.Match.Right) == fmt.Sprint(port)
				if hit && e.Counter != nil {
					return e.Counter.Packets
				}
			}
		}
		return 0
	}

	// Older than the capture: a reader, a listener, and a connection each has taken from it.
	if !all(step{target, "bind 7403"}, step{target, "listen 7410"}) {
		return
	}

	undo := bpf.NodeDropFullForSelftest(1 << 20)
	defer func() { undo() }()
	disable := map[string]bool{}
	for _, name := range strings.Split(collector.KnownSubsystems(), ", ") {
		disable[strings.TrimSpace(name)] = name != collector.SubsystemDrops
	}
	set := collector.NewSet(collector.SetConfig{PID: pid, Disable: disable})
	defer func() { set.Stop() }()
	probe := func(s *collector.Set) (out collector.ProbeStatus) {
		for _, p := range s.Probes() {
			if p.Name == collector.SubsystemDrops {
				out = p
			}
		}
		return out
	}
	format, err := dropFormat()
	if err != nil {
		broken("the kernel's event", err)
		return
	}
	if !strings.Contains(format, " reason;") {
		p := probe(set)
		g.check(axis, "a kernel that gives no reason leaves the probe unsupported, and nothing is counted",
			p.State == collector.ProbeUnsupported && strings.Contains(p.Detail, tdNoReasons) && set.DropsEBPF == nil,
			"unsupported: "+tdNoReasons, fmt.Sprintf("%v: %s", p.State, p.Detail))
		return
	}
	if set.DropsEBPF == nil {
		broken("start the probe", fmt.Errorf("%+v", probe(set)))
		return
	}
	scope := collector.NewDropsEBPFCollector()
	if err := scope.StartCgroup(pods[target].dir()); err != nil {
		broken("start it on the target's cgroup", err)
		return
	}
	defer scope.Stop()

	// last is the reading that has everything done by now.
	last := func(c *collector.DropsEBPFCollector) (out collector.PacketDrops) {
		from := time.Now()
		give := time.After(10 * time.Second)
		for {
			select {
			case v := <-c.Subscribe():
				if d, ok := v.(collector.PacketDrops); ok {
					if out = d; d.Timestamp.After(from.Add(100 * time.Millisecond)) {
						return out
					}
				}
			case <-give:
				broken("a reading", fmt.Errorf("none in 10s"))
				return out
			}
		}
	}

	if _, ok := tell(target, "to 127.0.0.1 7400 1 %d", tdClosed); !ok {
		return
	}
	if _, ok := tell(target, "tcp 127.0.0.1 7405 %d 1000", tdRefused); !ok {
		return
	}
	if !all(step{other, "to 127.0.0.1 7404 1 5"}, step{other, "tcp 127.0.0.1 7406 5 1000"}) {
		return
	}
	// Into the target's full buffer, and into the other's.
	if !all(step{other, fmt.Sprintf("to 127.0.0.1 7403 1 %d", tdFull)}) {
		return
	}
	got, ok := tell(target, "drain")
	if !ok || !all(step{other, "bind 7407"}, step{target, fmt.Sprintf("to 127.0.0.1 7407 1 %d", tdFull)}) {
		return
	}
	theirs, ok := tell(other, "drain")
	if !ok || !all(step{target, "bind 7408"}, step{other, fmt.Sprintf("to 127.0.0.1 7408 1 %d", tdFull)}) {
		return
	}
	later, ok := tell(target, "drain")
	if !ok || !all(step{target, fmt.Sprintf("connections 7409 %d", tdConns)}) {
		return
	}
	if noRules == "" {
		if !all(step{target, fmt.Sprintf("to 127.0.0.1 7401 1 %d", tdOutput)}, step{other, "to 127.0.0.1 7401 1 5"},
			step{other, "tcp 127.0.0.1 7410 1 300"}, step{target, "listen 7412"}, step{other, "tcp 127.0.0.1 7412 1 300"}) {
			return
		}
		if noVeth == "" && !all(step{target, fmt.Sprintf("to %s 7402 1 %d", tdHost, tdMachine)}, step{other, "to " + tdHost + " 7402 1 5"}) {
			return
		}
	}
	// What the target had, and another process has now.
	if !all(step{target, "unbind"}, step{other, "bind 7408"}, step{other, fmt.Sprintf("to 127.0.0.1 7408 1 %d", tdFull)},
		step{target, "from 7424 7413"}, step{other, "from 7424 7413"}, step{other, "from 7424 7413"}) {
		return
	}
	missed, ok := tell(other, "drain")
	if !ok {
		return
	}
	// In the machine's network namespace, of none of the two.
	if c, err := net.Dial("udp", "127.0.0.1:7414"); err != nil {
		broken("send in the machine's network namespace", err)
		return
	} else {
		for range 20 {
			_, _ = c.Write([]byte("drop"))
		}
		_ = c.Close()
	}
	noSix := inside("grep", "-q", "^0*1 ", "/proc/net/if_inet6").Run() != nil
	if noSix {
		g.skip(axis, "the same over IPv6", "there is no ::1 in a new network namespace")
	} else if !all(step{target, fmt.Sprintf("six 7415 %d", tdSix)}) {
		return
	}
	// A listener two processes accept from.
	if !all(step{target, "listen 7411"}, step{other, "hold 7421 7411"}, step{target, "accept"}, step{target, "accept child"}) {
		return
	}
	if !all(step{other, "hold 7422 7411"}) {
		return
	}
	if noRules == "" {
		if out, err := inside("nft", fmt.Sprintf("add rule ip %s output tcp dport 7421 counter drop; add rule ip %[1]s output tcp dport 7422 counter drop", tdTable)).CombinedOutput(); err != nil {
			broken("the rules on the connections", fmt.Errorf("%w: %s", err, out))
			return
		}
		time.Sleep(100 * time.Millisecond) // the child has accepted
		if !all(step{target, "say"}, step{target, "say child"}) {
			return
		}
		time.Sleep(300 * time.Millisecond) // and both repeat it
	}

	type line struct {
		n                              uint64
		role, reason, protocol, whence string
	}
	roles := map[collector.PacketDropRole]string{collector.PacketDropReceived: "received", collector.PacketDropSent: "sent", collector.PacketDropUnattributed: "unattributed"}
	of := func(d collector.PacketDrops, port uint16) (out line) {
		for _, r := range d.Rows {
			for _, p := range r.Peers {
				if p.Port != port {
					continue
				}
				out.n += p.Count
				out.role, out.reason, out.protocol, out.whence = roles[r.Role], r.Reason, r.Protocol, p.Address
				if p.OwnPort {
					out.whence += ", the target's port"
				}
				if r.Freed {
					out.reason += ", freed"
				}
			}
		}
		return out
	}
	total := func(d collector.PacketDrops, role collector.PacketDropRole, freed bool, protocol, reason string) (n uint64) {
		for _, r := range d.Rows {
			if r.Role == role && r.Freed == freed && (protocol == "" || r.Protocol == protocol) && (reason == "" || r.Reason == reason) {
				n += r.Count
			}
		}
		return n
	}
	ruled := uint64(0)
	if noRules == "" {
		ruled = counted("dport", 7421)
	}
	d := last(set.DropsEBPF)
	after := uint64(0)
	if noRules == "" {
		after = counted("dport", 7421)
	}
	is := func(what string, port uint16, want line) {
		got := of(d, port)
		g.check(axis, what, got == want, fmt.Sprintf("%+v", want), fmt.Sprintf("%+v", got))
	}
	is("the target's datagrams to a port nobody has open, by that port", 7400, line{tdClosed, "sent", "no_socket", "udp", "127.0.0.1"})
	is("its connections to one", 7405, line{tdRefused, "sent", "no_socket", "tcp", "127.0.0.1"})
	is("one from a port that another process has had since: the target's own, and not the other's two", 7413, line{1, "sent", "no_socket", "tcp", "127.0.0.1"})
	if !noSix {
		by := map[string]uint64{}
		for _, r := range d.Rows {
			for _, p := range r.Peers {
				if p.Port == 7415 && r.Role == collector.PacketDropSent && r.Reason == "no_socket" && p.Address == "::1" {
					by[r.Protocol] += p.Count
				}
			}
		}
		tcp := uint64(tdSix)
		if before518() {
			tcp = 0 // tcp_v6_rcv gives no reason there
		}
		g.check(axis, "both over IPv6", by["udp"] == tdSix && by["tcp"] == tcp, fmt.Sprintf("%d and %d, to ::1", tdSix, tcp), fmt.Sprint(by))
	}
	if before518() {
		freed := total(d, collector.PacketDropReceived, true, "udp", "not_specified")
		want := uint64(2*tdFull - got - later)
		g.check(axis, "datagrams its reader had no room for, which this kernel gives no reason for: of the target, with no cause",
			freed == want, fmt.Sprint(want), fmt.Sprint(freed))
	} else {
		is("another's datagrams that its reader had no room for, as many as it missed, the reader older than the capture", 7403,
			line{uint64(tdFull - got), "received", "socket_rcvbuff", "udp", "127.0.0.1, the target's port"})
		is("  and one it opened since, less what another process that has the port now missed", 7408, line{uint64(tdFull - later), "received", "socket_rcvbuff", "udp", "127.0.0.1, the target's port"})
		is("the target's datagrams that another's reader had no room for", 7407, line{uint64(tdFull - theirs), "sent", "socket_rcvbuff", "udp", "127.0.0.1"})
	}
	if noRules == "" {
		is("those a rule drops on their way out", 7401, line{tdOutput, "sent", "netfilter_drop", "udp", "127.0.0.1"})
		is("a connection to its listener that a rule drops, against the rule's own count", 7410,
			line{counted("dport", 7410), "received", "netfilter_drop", "tcp", "127.0.0.1, the target's port"})
		is("  and one to a listener it opened since", 7412,
			line{counted("dport", 7412), "received", "netfilter_drop", "tcp", "127.0.0.1, the target's port"})
		if noVeth == "" {
			is("those a rule of the machine's drops, known by their addresses, and none of the other process's", 7402,
				line{tdMachine, "sent", "netfilter_drop", "udp", tdHost})
		}
		shared := of(d, 7411)
		g.check(axis, "of a listener two processes accept from, the connection the target took, and not the one the other did",
			counted("dport", 7422) > 0 && shared.n > 0 && shared.n >= ruled && shared.n <= after && shared.role == "sent" && shared.reason == "netfilter_drop",
			fmt.Sprintf("%d to %d, sent, netfilter_drop", ruled, after), fmt.Sprintf("%+v", shared))
	}
	nobody := total(d, collector.PacketDropUnattributed, false, "udp", "") + total(d, collector.PacketDropUnattributed, false, "tcp", "")
	// What another's reader had no room for has its socket, and is in no count. Before 6.11
	// the event does not say which it was for.
	wantNobody := uint64(2*tdOther + 2)
	if !strings.Contains(format, " rx_sk;") && !before518() {
		wantNobody += uint64(tdFull - missed)
	}
	g.check(axis, "the other process's to closed ports are of nobody known, on a line of their own, with no address, and those of the machine's network namespace in none",
		nobody == wantNobody && of(d, 7404).n == 0 && of(d, 7406).n == 0, fmt.Sprint(wantNobody), fmt.Sprintf("%d%s", nobody, targetDropRows(d)))
	freed := total(d, collector.PacketDropReceived, true, "tcp", "") + total(d, collector.PacketDropSent, true, "tcp", "")
	g.check(axis, "200 connections that all worked have no line with a cause; what was let go of as they closed has its own",
		of(d, 7409).n == 0 && freed >= tdConns, fmt.Sprintf("0, and at least %d", tdConns), fmt.Sprintf("%d, and %d%s", of(d, 7409).n, freed, targetDropRows(d)))
	exact := d.LeftOut == 0 && d.Lost == 0 && d.FreedLost == 0 && d.UntrackedSockets == 0
	for _, r := range d.Rows {
		exact = exact && r.Count == r.Estimated && r.Function != ""
	}
	g.check(axis, "every count is whole, and each has the kernel's function", exact, "true", fmt.Sprintf("%v%s", exact, targetDropRows(d)))

	c := last(scope)
	g.check(axis, "by its cgroup, the same of what it sent since", of(c, 7400) == of(d, 7400) && of(c, 7405) == of(d, 7405),
		fmt.Sprintf("%+v, %+v", of(d, 7400), of(d, 7405)), fmt.Sprintf("%+v, %+v", of(c, 7400), of(c, 7405)))
	scope.Stop()

	// A flood, looked at in part.
	again := func(what string) bool {
		set.Stop()
		if set = collector.NewSet(collector.SetConfig{PID: pid, Disable: disable}); set.DropsEBPF == nil {
			broken(what, fmt.Errorf("%+v", probe(set)))
			return false
		}
		return true
	}
	undo()
	undo = bpf.NodeDropFullForSelftest(16)
	if !again("start the probe again") {
		return
	}
	if _, ok := tell(target, "to 127.0.0.1 7400 1 %d", tdFlood); !ok {
		return
	}
	d = last(set.DropsEBPF)
	var count, stands uint64
	for _, r := range d.Rows {
		if r.Role == collector.PacketDropSent && r.Reason == "no_socket" {
			count, stands = count+r.Count, stands+r.Estimated
		}
	}
	off := float64(stands)/tdFlood - 1
	g.check(axis, "a flood is counted in part, and said to be, with how many that stands for",
		count < tdFlood/4 && off > -0.15 && off < 0.15 && count+d.LeftOut == tdFlood, fmt.Sprintf("%d within 15%%", tdFlood), fmt.Sprintf("%d stand for %d, %d left out", count, stands, d.LeftOut))

	// No room.
	undo()
	undo = bpf.NodeDropFullForSelftest(1 << 20)
	defer bpf.NodeDropRowsForSelftest(1)()
	if !again("start the probe once more") {
		return
	}
	if !all(step{target, "to 127.0.0.1 7400 1 5"}, step{target, "to 127.0.0.1 7410 1 6"}, step{target, "tcp 127.0.0.1 7405 7 1000"}) {
		return
	}
	d = last(set.DropsEBPF)
	unknown := uint64(0)
	for _, r := range d.Rows {
		unknown += r.PeerUnknown
	}
	kept := total(d, collector.PacketDropSent, false, "", "no_socket")
	g.check(axis, "with room for one address, those past it are counted without, and past that said to be lost",
		kept+d.Lost == 18 && unknown > 0 && d.Lost > 0, "18 in all", fmt.Sprintf("%d, of them %d with no address, and %d lost", kept, unknown, d.Lost))
}

func targetDropRows(d collector.PacketDrops) string {
	out := ":"
	for _, r := range d.Rows {
		out += fmt.Sprintf(" [%d %v %s %s %s ×%d]", r.Role, r.Freed, r.Protocol, r.Reason, r.Function, r.Count)
	}
	return out
}
