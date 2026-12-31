package node

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func write(t *testing.T, text string, parts ...string) {
	t.Helper()
	path := filepath.Join(parts...)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// fakeNetns is a namespace's files, sockets and neighbours.
type fakeNetns struct {
	files map[string]string
	socks []tcpSocket
	neigh map[uint8][]neighbour
	stats [][]byte
	flows []flow
	addrs []string
	walks *int  // of flows
	err   error // of the dumps
}

func (n fakeNetns) read(path string) ([]byte, error) {
	if s, ok := n.files[path]; ok {
		return []byte(s), nil
	}
	return nil, &fs.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
}

func (n fakeNetns) sockets(states uint32, each func(tcpSocket)) error {
	for _, s := range n.socks {
		if states&(1<<s.state) != 0 {
			each(s)
		}
	}
	return n.err
}

func (n fakeNetns) roundTrips(each func(tcpSocket)) error {
	return n.sockets(1<<1|1<<tcpListen, each)
}

func (n fakeNetns) conntrack(each func([]byte)) error {
	for _, b := range n.stats {
		each(b)
	}
	return n.err
}

func (n fakeNetns) tracked(each func(flow)) error {
	if n.walks != nil {
		*n.walks++
	}
	for _, f := range n.flows {
		each(f)
	}
	return n.err
}

func (n fakeNetns) addresses(each func(netip.Addr)) error {
	for _, a := range n.addrs {
		each(netip.MustParseAddr(a))
	}
	return nil
}

func (n fakeNetns) neighbours(family uint8, each func(neighbour)) error {
	for _, k := range n.neigh[family] {
		each(k)
	}
	return n.err
}

// limitNode is a machine with a pod of one container, a service, and a network
// namespace for each: 1 is the machine's, where the service is, and 2 the pod's.
func limitNode(t *testing.T, spaces map[uint32]fakeNetns) (*Recorder, map[string]uint64) {
	o, _ := testOwners(t)
	o.sinceBoot = func() time.Duration { return time.Hour }
	in := map[int]uint32{1: 1, 10: 2, 20: 1}
	o.netnsOf = func(pid int) (uint32, time.Duration, error) {
		if in[pid] == 0 {
			return 0, 0, os.ErrNotExist
		}
		return in[pid], time.Second, nil
	}
	const pod = "/kubepods/burstable/pod" + podUID
	ids := map[string]uint64{}
	for name, path := range map[string]string{"above": "/kubepods", "pod": pod, "container": pod + "/" + cid, "service": "/system.slice/a.service"} {
		ids[name] = mkdir(t, o.root, path)
	}
	write(t, "10\n", o.root, pod, cid, "cgroup.procs")
	write(t, "20\n", o.root, "system.slice/a.service/cgroup.procs")
	l := &limitReader{proc: t.TempDir(), owners: o}
	l.fds = func(dir string) (uint64, error) { // a directory's size means nothing outside /proc
		e, err := os.ReadDir(dir)
		return uint64(len(e)), err
	}
	l.enter = func(list []netnsAt, f func(netnsAt, netView, error)) error {
		for _, n := range list {
			v, ok := spaces[n.ino]
			if !ok && n.pid != 0 {
				f(n, nil, syscall.EPERM)
				continue
			}
			f(n, v, nil)
		}
		return nil
	}
	return &Recorder{owners: o, limits: l, clock: newClock(func() (time.Time, time.Duration) { return time.Unix(1_700_000_000, 0), 0 })}, ids
}

func readLimit(t *testing.T, r *Recorder, req *pb.ReadLimitsRequest) *pb.NodeLimitReading {
	t.Helper()
	out, err := r.ReadLimits(context.Background(), req)
	if err != nil || len(out.Readings) != 1 {
		t.Fatalf("%v, %v", out, err)
	}
	return out.Readings[0]
}

func of(r ...pb.NodeLimitResource) *pb.ReadLimitsRequest { return &pb.ReadLimitsRequest{Resources: r} }

// said is a row in short: its scope, whose it is, level of ceiling, and why not.
func said(row *pb.NodeLimit) string {
	num := func(n *uint64) string {
		if n == nil {
			return "-"
		}
		return fmt.Sprint(*n)
	}
	who := strings.ToLower(strings.TrimPrefix(row.Owner.Attribution.String(), "NODE_ATTRIBUTION_"))
	scope := strings.ToLower(strings.TrimPrefix(row.Scope.String(), "NODE_LIMIT_SCOPE_"))
	return strings.TrimSpace(fmt.Sprintf("%s %s %s/%s %s", scope, who, num(row.Level), num(row.Ceiling), row.Unread))
}

func rowsSaid(l *pb.NodeLimitReading) (out []string) {
	for _, r := range l.Rows {
		out = append(out, said(r))
	}
	return out
}

func want(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// The nearest to its ceiling comes first, a cgroup with none is counted, and a
// figure that was not read is not a 0.
func TestCgroupLimits(t *testing.T) {
	r, _ := limitNode(t, nil)
	root := r.owners.root
	pod := filepath.Join(root, "kubepods/burstable/pod"+podUID)
	write(t, "max\n", root, "kubepods/pids.max")
	write(t, "100\n", pod, "pids.max")
	write(t, "20\n", pod, "pids.current")
	write(t, "max 7\n", pod, "pids.events")
	write(t, "30\n", pod, cid, "pids.max")
	write(t, "20\n", pod, cid, "pids.current")
	write(t, "50\n", root, "system.slice/a.service/pids.max")
	if err := os.Mkdir(filepath.Join(root, "system.slice/a.service/pids.current"), 0o755); err != nil { // no number to read, for root either
		t.Fatal(err)
	}
	l := readLimit(t, r, of(cgroupPIDs))
	want(t, "pids", rowsSaid(l), "cgroup pod 20/30", "cgroup pod 20/100", "cgroup host -/50 EISDIR: pids.current")
	if l.Unlimited != 1 || l.UnreadRows != 1 || l.OmittedRows != 0 || len(l.Gaps) != 0 {
		t.Errorf("%v", l)
	}
	if c := l.Rows[1].Counters; len(c) != 1 || c[0].Name != "max" || c[0].Value != 7 {
		t.Errorf("counters %v", c)
	}
	if l.Rows[0].Counters != nil {
		t.Errorf("counters nobody read: %v", l.Rows[0].Counters)
	}

	write(t, "1000\n", pod, cid, "memory.max")
	write(t, "990\n", pod, cid, "memory.current")
	write(t, "anon 90\nfile 900\nactive_file 300\ninactive_file 500\n", pod, cid, "memory.stat")
	write(t, "low 0\nhigh 0\nmax 4\noom 2\noom_kill 1\n", pod, cid, "memory.events")
	l = readLimit(t, r, of(cgroupMem))
	want(t, "memory", rowsSaid(l), "cgroup pod 990/1000")
	if got := l.Rows[0].GetReclaimableBytes(); got != 800 {
		t.Errorf("reclaimable %d", got)
	}
	if c := fmt.Sprint(l.Rows[0].Counters); strings.Count(c, "name:") != 3 {
		t.Errorf("counters %s", c)
	}

	req := of(cgroupPIDs)
	req.Top = 1
	if l = readLimit(t, r, req); len(l.Rows) != 1 || l.OmittedRows != 2 || l.UnreadRows != 1 {
		t.Errorf("cut to one: %v", l)
	}
}

// A workload that is named has its own ceilings and the ones above it, and nobody
// else's. One that is not there is refused.
func TestLimitsOfAWorkload(t *testing.T) {
	spaces := map[uint32]fakeNetns{}
	r, ids := limitNode(t, spaces)
	for ino, cgroup := range map[uint32]uint64{1: ids["service"], 2: ids["container"]} {
		spaces[ino] = fakeNetns{files: map[string]string{
			"sys/net/netfilter/nf_conntrack_count": fmt.Sprint(ino), "sys/net/netfilter/nf_conntrack_max": "100",
		}, socks: []tcpSocket{{state: tcpListen, local: netip.MustParseAddrPort("0.0.0.0:80"), queued: ino, most: 9, cgroup: cgroup}}}
	}
	for _, c := range []string{"kubepods", "kubepods/burstable/pod" + podUID, "kubepods/burstable/pod" + podUID + "/" + cid, "system.slice/a.service"} {
		write(t, "10\n", r.owners.root, c, "pids.max")
		write(t, "1\n", r.owners.root, c, "pids.current")
	}
	for name, req := range map[string]*pb.ReadLimitsRequest{
		"by pod": {PodUids: []string{podUID}}, "by cgroup": {CgroupIds: []uint64{ids["pod"]}},
	} {
		req.Resources = []pb.NodeLimitResource{cgroupPIDs}
		l := readLimit(t, r, req)
		got := rowsSaid(l)
		slices.Sort(got)
		want(t, name, got, "cgroup host 1/10", "cgroup pod 1/10", "cgroup pod 1/10")
		req.Resources = []pb.NodeLimitResource{conntrack}
		want(t, name, rowsSaid(readLimit(t, r, req)), "network_namespace pod 2/100")
		req.Resources = []pb.NodeLimitResource{acceptQueue}
		want(t, name, rowsSaid(readLimit(t, r, req)), "socket pod 2/10")
	}
	_, err := r.ReadLimits(context.Background(), &pb.ReadLimitsRequest{PodUids: []string{"2" + podUID[1:]}})
	var no *Refusal
	if !errors.As(err, &no) || no.Reason != "NOT_FOUND" {
		t.Errorf("a pod that is not here: %v", err)
	}
}

// A port is held towards one destination, by who opened the connection. What the
// kernel does not pick from is no part of either figure.
func TestPortsHeld(t *testing.T) {
	src, dst := "10.0.0.2", netip.MustParseAddrPort("10.0.0.9:443")
	sock := func(state uint8, port int, to netip.AddrPort, cgroup uint64) tcpSocket {
		return tcpSocket{state: state, local: netip.MustParseAddrPort(fmt.Sprintf("%s:%d", src, port)), remote: to, cgroup: cgroup}
	}
	other := netip.MustParseAddrPort("10.0.0.9:80")
	files := map[string]string{
		"sys/net/ipv4/ip_local_port_range":     "40000\t40009\n",
		"sys/net/ipv4/ip_local_reserved_ports": "8080,40002-40003,40009-40020\n",
	}
	spaces := map[uint32]fakeNetns{1: {files: files}}
	r, ids := limitNode(t, spaces)
	pod := fakeNetns{files: files, socks: []tcpSocket{
		sock(1, 40000, dst, ids["container"]), sock(2, 40001, dst, ids["container"]), sock(1, 40004, dst, ids["service"]),
		sock(tcpTimeWait, 40005, dst, 0), sock(tcpFinWait2, 40006, dst, 0),
		sock(1, 9999, dst, ids["container"]),  // its own bind, out of the range
		sock(1, 40000, other, ids["service"]), // the same port, to somewhere else
	}}
	spaces[2] = pod
	l := readLimit(t, r, of(ports))
	want(t, "ports", rowsSaid(l), "destination pod 5/7", "destination pod 1/7")
	top := l.Rows[0]
	if top.Local != src || top.Remote != dst.String() || top.GetTimeWait() != 2 || top.NetworkNamespace != 2 {
		t.Errorf("%v", top)
	}
	if c := top.Consumers; len(c) != 2 || c[0].Owner.PodUid != podUID || c[0].Count != 2 || c[1].Count != 1 {
		t.Errorf("consumers %v", c)
	}

	pod.files = nil
	spaces[2] = pod
	l = readLimit(t, r, of(ports))
	want(t, "with no range", rowsSaid(l), "destination pod 6/- ENOENT: ip_local_port_range", "destination pod 1/- ENOENT: ip_local_port_range")
	pod.err = syscall.EPERM
	spaces[2] = pod
	if l = readLimit(t, r, of(ports)); len(l.Gaps) != 1 || !strings.HasPrefix(l.Gaps[0], "EPERM: ") {
		t.Errorf("a dump that failed: %v", l.Gaps)
	}
}

// The machine's one table has every namespace's entries, and from 7.4 each has its
// own. A permanent entry is in the kernel's count of them and not in what it limits.
func TestNeighbourTables(t *testing.T) {
	const stat = "entries  allocs table_fulls\n%08x  00000001 00000002\n%08x  00000001 0000000a\n"
	thresh := "sys/net/ipv4/neigh/default/gc_thresh3"
	stale, permanent, learned, validated := neighbour{state: 4}, neighbour{state: 0x80}, neighbour{state: 2, flags: 1 << 4}, neighbour{state: 2, ext: 1 << 2}
	machines := fakeNetns{
		files: map[string]string{neighStat["ipv4"]: fmt.Sprintf(stat, 20, 20), thresh: "1024"},
		neigh: map[uint8][]neighbour{2: {stale, permanent, learned}},
	}
	pods := fakeNetns{neigh: map[uint8][]neighbour{2: {stale, stale, stale, validated}}}
	r, _ := limitNode(t, map[uint32]fakeNetns{1: machines, 2: pods, 0: {}})
	l := readLimit(t, r, of(neighbours))
	want(t, "one table", rowsSaid(l), "node node 17/1024")
	if c := l.Rows[0].Consumers; len(c) != 2 || c[0].Owner.PodUid != podUID || c[0].Count != 3 || c[1].Count != 1 {
		t.Errorf("consumers %v", c)
	}
	if c := l.Rows[0].Counters; len(c) != 1 || c[0].Value != 12 {
		t.Errorf("counters %v", c)
	}

	pods.files = map[string]string{neighStat["ipv4"]: fmt.Sprintf(stat, 4, 4), thresh: "8"}
	r, _ = limitNode(t, map[uint32]fakeNetns{1: machines, 2: pods, 0: pods})
	l = readLimit(t, r, of(neighbours))
	want(t, "a table each", rowsSaid(l), "network_namespace pod 3/8", "network_namespace node 18/1024")

	// Not known which: no row takes one for the other.
	r, _ = limitNode(t, map[uint32]fakeNetns{1: machines, 2: pods})
	enter := r.limits.enter
	r.limits.enter = func(list []netnsAt, f func(netnsAt, netView, error)) error {
		return enter(list, func(n netnsAt, v netView, err error) {
			if n.pid == 0 {
				err = syscall.EPERM
			}
			f(n, v, err)
		})
	}
	if l = readLimit(t, r, of(neighbours)); len(l.Rows) != 0 || len(l.Gaps) != 1 {
		t.Errorf("%v", l)
	}
}

func TestConntrack(t *testing.T) {
	view := func(n, most string) fakeNetns {
		return fakeNetns{files: map[string]string{
			"sys/net/netfilter/nf_conntrack_count": n + "\n", "sys/net/netfilter/nf_conntrack_max": most + "\n",
			"thread-self/net/stat/nf_conntrack": "entries  insert_failed drop early_drop icmp_error\n00000005  00000000 00000010 00000000 00000000\n00000005  00000001 00000001 00000000 00000000\n",
		}}
	}
	r, _ := limitNode(t, map[uint32]fakeNetns{1: view("50", "100"), 2: view("90", "100")})
	l := readLimit(t, r, of(conntrack))
	want(t, "by namespace", rowsSaid(l), "network_namespace pod 90/100", "network_namespace node 50/100")
	if c := l.Rows[0].Counters; len(c) != 3 || c[0].Name != "drop" || c[0].Value != 17 || c[2].Value != 1 {
		t.Errorf("counters %v", c)
	}
	// A kernel without the file, asked by netlink; and one that does not answer.
	other := func(err error, stats ...[]byte) *pb.NodeLimitReading {
		n := view("90", "100")
		delete(n.files, "thread-self/net/stat/nf_conntrack")
		n.stats, n.err = stats, err
		r, _ := limitNode(t, map[uint32]fakeNetns{1: {}, 2: n})
		return readLimit(t, r, of(conntrack))
	}
	cpu := func(drop byte) []byte { // CTA_STATS_FOUND, _DROP and _EARLY_DROP
		b := []byte{0, 0, 0, 0}
		for typ, n := range map[uint16]byte{2: 99, 10: drop, 11: 1} {
			b = binary.NativeEndian.AppendUint16(b, 8)
			b = binary.NativeEndian.AppendUint16(b, typ)
			b = append(b, 0, 0, 0, n)
		}
		return b
	}
	l = other(nil, cpu(3), cpu(4))
	if c := l.Rows[0].Counters; len(l.Gaps) != 0 || len(c) != 2 || c[0].Value != 7 || c[1].Value != 2 {
		t.Errorf("by netlink: %v", l)
	}
	if l = other(syscall.EINVAL); len(l.Rows[0].Counters) != 0 || len(l.Gaps) != 1 || !strings.HasPrefix(l.Gaps[0], "EINVAL: what the kernel counted") {
		t.Errorf("counters nobody tells: %v", l)
	}
	r, _ = limitNode(t, map[uint32]fakeNetns{1: view("50", "0"), 2: view("50", "0")})
	if l = readLimit(t, r, of(conntrack)); l.UnreadRows != 0 {
		t.Errorf("no maximum is not one unread: %v", l)
	}
	want(t, "no maximum", rowsSaid(l), "network_namespace node 50/-", "network_namespace pod 50/-")

	r, _ = limitNode(t, map[uint32]fakeNetns{1: {}, 2: {}})
	if l = readLimit(t, r, of(conntrack)); len(l.Rows) != 0 || len(l.Gaps) != 1 || !strings.Contains(l.Gaps[0], "not loaded") {
		t.Errorf("no module: %v", l)
	}
	r, _ = limitNode(t, map[uint32]fakeNetns{1: view("1", "100")}) // the pod's cannot be entered
	if l = readLimit(t, r, of(conntrack)); len(l.Rows) != 1 || len(l.Gaps) != 2 || !strings.HasPrefix(l.Gaps[0], "EPERM: 1 network") || !strings.Contains(l.Gaps[1], "not told as theirs") {
		t.Errorf("a namespace shut: %v", l)
	}
}

func TestProcessAndNodeLimits(t *testing.T) {
	r, _ := limitNode(t, nil)
	proc := r.limits.proc
	put := func(pid string, fds, soft, threads int) {
		for i := range fds {
			write(t, "", proc, pid, "fd", fmt.Sprint(i))
		}
		write(t, fmt.Sprintf("Limit                     Soft Limit           Hard Limit           Units     \nMax processes             1                    1                    processes \nMax open files            %d                 4096                 files     \n", soft), proc, pid, "limits")
		write(t, pid+" (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 "+fmt.Sprint(threads)+" 0 5 0 0\n", proc, pid, "stat")
	}
	put("10", 6, 8, 40)
	put("20", 3, 1024, 2)
	write(t, "0.1 0.2 0.3 2/50 999\n", proc, "loadavg")
	write(t, "96\t0\t200\n", proc, "sys/fs/file-nr")
	write(t, "200\n", proc, "sys/fs/file-max")
	write(t, "1000\n", proc, "sys/kernel/threads-max")
	write(t, "500\n", proc, "sys/kernel/pid_max")

	l := readLimit(t, r, of(processFDs))
	want(t, "descriptors", rowsSaid(l), "process pod 6/8", "process host 3/1024")
	if l.Rows[0].Process.Pid != 10 {
		t.Errorf("%v", l.Rows[0])
	}
	l = readLimit(t, r, of(nodeThreads))
	want(t, "threads", rowsSaid(l), "node node 50/500")
	if row := l.Rows[0]; row.CeilingFrom != "kernel.pid_max" || len(row.Consumers) != 2 || row.Consumers[0].Count != 40 || row.Consumers[0].Owner.PodUid != podUID {
		t.Errorf("%v", l)
	}
	if err := os.Remove(filepath.Join(proc, "sys/fs/file-nr")); err != nil {
		t.Fatal(err)
	}
	l = readLimit(t, r, of(nodeFiles))
	want(t, "files, with no level", rowsSaid(l), "node node -/200 ENOENT: fs.file-nr")
	n, err := softLimit(filepath.Join(proc, "10/limits"), "Max open files")
	if n != 8 || err != nil {
		t.Errorf("soft limit %d, %v", n, err)
	}
	if n, err := softLimit(filepath.Join(proc, "10/limits"), "Max file size"); err == nil {
		t.Errorf("a limit that is not there reads %d", n)
	}
}

func TestReservedIn(t *testing.T) {
	for list, n := range map[string]uint64{"\n": 0, "": 0, "40000": 1, "39999": 0, "1-65535": 10, "39990-40001,40009-40010,8080": 3} {
		if got := reservedIn(list, 40000, 40009); got != n {
			t.Errorf("%q: %d, want %d", list, got, n)
		}
	}
}

// What the kernel sends, byte by byte: struct inet_diag_msg and struct ndmsg.
func TestNetlinkAnswers(t *testing.T) {
	attr := func(typ uint16, v []byte) []byte {
		b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(v)))
		return append(binary.NativeEndian.AppendUint16(b, typ), v...)
	}
	b := make([]byte, inetDiagMsg)
	b[0], b[1] = 10, tcpListen
	binary.BigEndian.PutUint16(b[4:], 8080)
	copy(b[8:], netip.MustParseAddr("::ffff:10.1.2.3").AsSlice())
	binary.NativeEndian.PutUint32(b[56:], 3)
	binary.NativeEndian.PutUint32(b[60:], 128)
	b = append(b, attr(8, []byte{0, 0, 0, 0})...) // INET_DIAG_SHUTDOWN
	b = append(b, attr(inetDiagCgroup, binary.NativeEndian.AppendUint64(nil, 77))...)
	s, ok := parseSocket(b)
	if !ok || s.state != tcpListen || s.local.String() != "10.1.2.3:8080" || s.queued != 3 || s.most != 128 || s.cgroup != 77 {
		t.Errorf("%+v", s)
	}
	if _, ok := parseSocket(b[:40]); ok {
		t.Error("a cut socket was taken")
	}

	k := make([]byte, ndMsg)
	binary.NativeEndian.PutUint16(k[8:], 4)
	k = append(k, attr(ndaFlagsExt, binary.NativeEndian.AppendUint32(nil, 1<<2))...)
	if n, ok := parseNeighbour(k); !ok || n.state != 4 || !n.exempt() {
		t.Errorf("%+v", n)
	}

	msg := func(typ uint16, body []byte) []byte {
		h := make([]byte, nlmsgHeader)
		binary.NativeEndian.PutUint32(h, uint32(nlmsgHeader+len(body)))
		binary.NativeEndian.PutUint16(h[4:], typ)
		return append(h, body...)
	}
	seen := 0
	count := func([]byte) { seen++ }
	if done, err := eachReply(slices.Concat(msg(20, k), msg(20, k)), count); done || err != nil || seen != 2 {
		t.Errorf("two of a dump: %v, %v, %d", done, err, seen)
	}
	if done, err := eachReply(slices.Concat(msg(20, k), msg(3, make([]byte, 4))), count); !done || err != nil || seen != 3 {
		t.Errorf("its end: %v, %v, %d", done, err, seen)
	}
	no := int32(-int32(syscall.ENOENT))
	if done, err := eachReply(msg(2, binary.NativeEndian.AppendUint32(nil, uint32(no))), count); !done || !errors.Is(err, syscall.ENOENT) {
		t.Errorf("a refusal: %v, %v", done, err)
	}
	if _, err := eachReply(msg(20, k)[:20], count); err == nil {
		t.Error("a cut answer read as whole")
	}
}

func TestTCPSockets(t *testing.T) {
	for text, n := range map[string]uint64{
		"sockets: used 9\nTCP: inuse 0 orphan 0 tw 0 alloc 7 mem 1\nUDP: inuse 3 mem 0\n": 0,
		"sockets: used 9\nTCP: inuse 2 orphan 1 tw 5 alloc 7 mem 1\nUDP: inuse 3 mem 0\n": 7,
		"TCP6: inuse 4\nUDP6: inuse 1\n": 4, "": 0,
	} {
		if got := tcpSockets(text); got != n {
			t.Errorf("%q: %d, want %d", text, got, n)
		}
	}
}

func TestCheckLimits(t *testing.T) {
	for _, bad := range []*pb.ReadLimitsRequest{
		{Resources: []pb.NodeLimitResource{0}}, {Resources: []pb.NodeLimitResource{99}}, {Top: 101}, {PodUids: []string{""}}, {CgroupIds: []uint64{0}},
	} {
		if CheckLimits(bad) == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if err := CheckLimits(&pb.ReadLimitsRequest{Resources: limitResources, Top: 100}); err != nil {
		t.Error(err)
	}
}
