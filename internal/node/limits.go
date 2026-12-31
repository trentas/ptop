package node

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The kernel's ceilings, and the level against each (#231). They are read when
// they are asked for, from procfs, cgroupfs, netlink and an eBPF iterator. What each is held to, and
// whose it is, was read in the kernel's source for 5.10 to 7.4 (docs/design/node.md).

const (
	conntrack   = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CONNTRACK
	ports       = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PORTS
	acceptQueue = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_ACCEPT_QUEUE
	neighbours  = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NEIGHBOURS
	processFDs  = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_PROCESS_FDS
	nodeFiles   = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NODE_FILES
	cgroupPIDs  = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CGROUP_PIDS
	nodeThreads = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_NODE_THREADS
	cgroupMem   = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_CGROUP_MEMORY

	inotifyInstances = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_INOTIFY_INSTANCES
	inotifyWatches   = pb.NodeLimitResource_NODE_LIMIT_RESOURCE_INOTIFY_WATCHES

	scopeNode   = pb.NodeLimitScope_NODE_LIMIT_SCOPE_NODE
	scopeNetns  = pb.NodeLimitScope_NODE_LIMIT_SCOPE_NETWORK_NAMESPACE
	scopeCgroup = pb.NodeLimitScope_NODE_LIMIT_SCOPE_CGROUP
)

// limitResources in the order an answer has them.
var limitResources = []pb.NodeLimitResource{
	conntrack, ports, acceptQueue, neighbours, processFDs, nodeFiles, cgroupPIDs, nodeThreads, cgroupMem,
	inotifyInstances, inotifyWatches,
}

const (
	defaultTopLimits = 10
	maxTopLimits     = 100
	maxConsumers     = 5
	// maxDestinations bounds the destinations counted in one network namespace.
	maxDestinations = 1 << 16
)

// CheckLimits refuses a request that would be answered with something other than
// what it asks for.
func CheckLimits(req *pb.ReadLimitsRequest) error {
	for _, r := range req.Resources {
		if !slices.Contains(limitResources, r) {
			return fmt.Errorf("this ptop reads no limit %d", int32(r))
		}
	}
	if req.Top > maxTopLimits {
		return fmt.Errorf("top of %d is over the most, %d", req.Top, maxTopLimits)
	}
	return CheckSummary(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// netnsAt is a network namespace, by a process in it. Pid 0 is one made for the
// look and gone after it.
type netnsAt struct {
	ino   uint32
	pid   int
	owner *pb.NodeOwner
}

// netView is a network namespace from inside.
type netView interface {
	// read reads a file under /proc whose content is the namespace's.
	read(path string) ([]byte, error)
	sockets(states uint32, each func(tcpSocket)) error
	// roundTrips is the established connections, with rtt and acked, and the listeners.
	roundTrips(each func(tcpSocket)) error
	neighbours(family uint8, each func(neighbour)) error
	// conntrack asks for the counters that /proc/net/stat/nf_conntrack has, one body
	// for each CPU.
	conntrack(each func([]byte)) error
	// tracked is every connection in the namespace's table.
	tracked(each func(flow)) error
	addresses(each func(netip.Addr)) error
}

// tcpSocket is one that inet_diag tells of.
type tcpSocket struct {
	state         uint8
	local, remote netip.AddrPort
	queued, most  uint32 // of a listener: waiting for accept(), and its backlog
	cgroup        uint64 // 0: its socket is gone, and the kernel holds its port alone
	cookie        uint64 // no other socket's since the boot

	rtt   time.Duration // the kernel's smoothed one
	acked uint64        // bytes, and one for the SYN
}

const (
	tcpFinWait2 = 5
	tcpTimeWait = 6
	tcpListen   = 10
)

type neighbour struct {
	state uint16 // NUD_*
	flags uint8  // NTF_*
	ext   uint32 // NTF_EXT_*
}

// exempt reports whether the entry is not held to the table's ceiling, as
// neigh_update_gc_list has it. EXT_VALIDATED came with its exemption, in 6.18.
func (n neighbour) exempt() bool {
	const permanent, extLearned, extValidated = 0x80, 1 << 4, 1 << 2
	return n.state&permanent != 0 || n.flags&extLearned != 0 || n.ext&extValidated != 0
}

// limitReader reads them. Tests have a /proc of their own, and namespaces.
type limitReader struct {
	proc   string
	owners *owners
	fds    func(dir string) (uint64, error)
	// enter calls f in each namespace, or with why it could not be entered.
	enter func(list []netnsAt, f func(netnsAt, netView, error)) error
	// neighNetns is whether each namespace has neighbour tables of its own. Nil:
	// not known yet.
	neighNetns *bool

	openInotify func() (inotifyReader, error)
	inotify     inotifyReader // nil until it is asked for
	watches     func(tid, fd uint32) (uint64, error)
}

func newLimitReader(o *owners) *limitReader {
	l := &limitReader{proc: "/proc", owners: o, fds: countFDs, enter: enterNetns, openInotify: openInotify}
	l.watches = l.countWatches
	return l
}

// limitReading is a resource's rows before the answer is cut.
type limitReading struct {
	rows      []*pb.NodeLimit
	cut       uint64 // rows that were left out already
	gaps      []string
	unlimited uint64
}

func (l *limitReading) gap(format string, args ...any) {
	if s := fmt.Sprintf(format, args...); !slices.Contains(l.gaps, s) {
		l.gaps = append(l.gaps, s)
	}
}

// errnoOf is an error as a row says it: the errno, and no path, which can name a
// container.
func errnoOf(err error) string {
	var no syscall.Errno
	if errors.As(err, &no) {
		return collector.ErrnoName(int(no))
	}
	return "no number"
}

// ended reports whether what was read is there no more: it is no gap, and no row.
func ended(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENODEV)
}

func unread(row *pb.NodeLimit, err error, of string) {
	if row.Unread == "" {
		row.Unread = errnoOf(err) + ": " + of
	}
}

// figure is a file of one number, or its nth field.
func figure(b []byte, err error, n int) (uint64, error) {
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if n >= len(f) {
		return 0, errors.New("a short file")
	}
	return strconv.ParseUint(f[n], 10, 64)
}

// put sets one of a row's two figures.
func put(row *pb.NodeLimit, to **uint64, n uint64, err error, of string) {
	if err != nil {
		unread(row, err, of)
		return
	}
	*to = &n
}

// wanted is the workloads a request names. Nil: every one.
type wanted struct {
	matches []func(*pb.NodeOwner) bool
	paths   []string        // of their cgroups
	netns   map[uint32]bool // that their processes are in
}

func (w *wanted) owns(o *pb.NodeOwner) bool {
	return w == nil || slices.ContainsFunc(w.matches, func(m func(*pb.NodeOwner) bool) bool { return m(o) })
}

// under reports whether a cgroup's ceiling binds one of them: it is theirs, or
// above it.
func (w *wanted) under(o *pb.NodeOwner) bool {
	below := strings.TrimSuffix(o.CgroupPath, "/") + "/"
	return w.owns(o) || slices.ContainsFunc(w.paths, func(p string) bool { return strings.HasPrefix(p, below) })
}

func (w *wanted) in(ino uint32) bool { return w == nil || w.netns[ino] }

// ReadLimits reads the ceilings asked for, and the level against each.
func (r *Recorder) ReadLimits(ctx context.Context, req *pb.ReadLimitsRequest) (*pb.ReadLimitsResponse, error) {
	defer r.answering()()
	r.limitMu.Lock()
	defer r.limitMu.Unlock()
	r.owners.refresh()
	w, err := r.wantedLimits(req)
	if err != nil {
		return nil, err
	}
	of := req.Resources
	if len(of) == 0 {
		of = limitResources
	}
	top := cmp.Or(int(req.Top), defaultTopLimits)
	asked := func(some ...pb.NodeLimitResource) (out []pb.NodeLimitResource) {
		for _, s := range some {
			if slices.Contains(of, s) {
				out = append(out, s)
			}
		}
		return out
	}
	out := &pb.ReadLimitsResponse{Ptop: r.opts.Build}
	for _, group := range []struct {
		of   []pb.NodeLimitResource
		read func([]pb.NodeLimitResource, *wanted) map[pb.NodeLimitResource]*limitReading
	}{
		{asked(conntrack, ports, acceptQueue, neighbours), r.limits.namespaces},
		{asked(processFDs, nodeFiles, nodeThreads), r.limits.processes},
		{asked(cgroupPIDs, cgroupMem), r.limits.cgroups},
		{asked(inotifyInstances, inotifyWatches), r.limits.users},
	} {
		if len(group.of) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		began, at := time.Now(), timestamppb.New(r.clock.now())
		read := group.read(group.of, w)
		if tracks := read[conntrack]; tracks != nil {
			r.limits.whoTracks(tracks)
		}
		took := time.Since(began)
		for _, res := range group.of {
			out.Readings = append(out.Readings, read[res].answer(res, at, took, top))
		}
	}
	slices.SortFunc(out.Readings, func(a, b *pb.NodeLimitReading) int {
		return cmp.Compare(slices.Index(limitResources, a.Resource), slices.Index(limitResources, b.Resource))
	})
	return outward(r.clock, out), nil
}

// wantedLimits finds the workloads a request names. One that is not on the node is
// refused: no row of its would read as no limit.
func (r *Recorder) wantedLimits(req *pb.ReadLimitsRequest) (*wanted, error) {
	named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, nil)
	if len(named) == 0 {
		return nil, nil
	}
	var matches []func(*pb.NodeOwner) bool
	for _, n := range named {
		if !n.known {
			return nil, refuse("NOT_FOUND", "no cgroup of %s is on the node", cmp.Or(n.owner.PodUid, fmt.Sprint(n.owner.CgroupId)))
		}
		matches = append(matches, n.matches)
	}
	return r.owners.wanted(matches), nil
}

// wanted finds what binds the workloads that matches name.
func (o *owners) wanted(matches []func(*pb.NodeOwner) bool) *wanted {
	w := &wanted{matches: matches, netns: map[uint32]bool{}}
	of, _ := o.dirs(w.owns)
	for _, c := range of {
		w.paths = append(w.paths, c.CgroupPath)
	}
	procs, _ := o.processes()
	for _, p := range procs {
		if !w.owns(p.owner) {
			continue
		}
		if ino, _, err := o.netnsOf(p.pid); err == nil {
			w.netns[ino] = true
		}
	}
	return w
}

// answer sorts a reading's rows and cuts them.
func (l *limitReading) answer(of pb.NodeLimitResource, at *timestamppb.Timestamp, took time.Duration, top int) *pb.NodeLimitReading {
	share := func(r *pb.NodeLimit) float64 {
		if r.Level == nil || r.Ceiling == nil {
			return -1
		}
		return float64(*r.Level) / float64(max(*r.Ceiling, 1))
	}
	slices.SortStableFunc(l.rows, func(a, b *pb.NodeLimit) int {
		return cmp.Or(cmp.Compare(share(b), share(a)), cmp.Compare(b.GetLevel(), a.GetLevel()))
	})
	out := &pb.NodeLimitReading{
		Resource: of, Time: at, TookNs: uint64(took), Gaps: l.gaps, Unlimited: l.unlimited,
		Rows: l.rows[:min(top, len(l.rows))],
	}
	out.OmittedRows = uint64(len(l.rows)-len(out.Rows)) + l.cut
	for _, r := range l.rows {
		if r.Unread != "" {
			out.UnreadRows++
		}
	}
	for _, r := range out.Rows {
		if r.Process != nil {
			r.Process = processNow(int(r.Process.Pid))
		}
	}
	return out
}

// tallyBy counts what workloads hold.
type tallyBy map[string]*pb.NodeLimitConsumer

func (t tallyBy) add(o *pb.NodeOwner, n uint64) {
	if n == 0 {
		return
	}
	key, w := workloadOf(o)
	if t[key] == nil {
		t[key] = &pb.NodeLimitConsumer{Owner: w}
	}
	t[key].Count += n
}

// consume puts the first of them in a row.
func (t tallyBy) consume(row *pb.NodeLimit) {
	all := make([]*pb.NodeLimitConsumer, 0, len(t))
	for _, c := range t {
		all = append(all, c)
	}
	slices.SortFunc(all, func(a, b *pb.NodeLimitConsumer) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Owner.CgroupPath+a.Owner.PodUid, b.Owner.CgroupPath+b.Owner.PodUid))
	})
	n := min(len(all), maxConsumers)
	row.Consumers = all[:n]
	for _, c := range all[n:] {
		row.OtherConsumers += c.Count
	}
}

func readingsOf(of []pb.NodeLimitResource) map[pb.NodeLimitResource]*limitReading {
	out := map[pb.NodeLimitResource]*limitReading{}
	for _, res := range of {
		out[res] = &limitReading{}
	}
	return out
}

// cgroups reads the ceilings that cgroups have.
func (l *limitReader) cgroups(of []pb.NodeLimitResource, w *wanted) map[pb.NodeLimitResource]*limitReading {
	out := readingsOf(of)
	list, root := l.owners.dirs(func(*pb.NodeOwner) bool { return true })
	for res, into := range out {
		switch {
		case root == "":
			into.gap("the cgroup hierarchy cannot be read")
			continue
		case l.owners.v1:
			into.gap("containers have their limits in cgroup v1 hierarchies, which are not read")
		}
		name := "pids"
		if res == cgroupMem {
			name = "memory"
		}
		for _, o := range list {
			if !w.under(o) {
				continue
			}
			dir := filepath.Join(root, o.CgroupPath)
			b, err := os.ReadFile(filepath.Join(dir, name+".max"))
			if ended(err) { // or the controller is not on there
				continue
			}
			if strings.TrimSpace(string(b)) == "max" {
				into.unlimited++
				continue
			}
			row := &pb.NodeLimit{Scope: scopeCgroup, Owner: o, CeilingFrom: name + ".max"}
			n, err := figure(b, err, 0)
			put(row, &row.Ceiling, n, err, name+".max")
			b, err = os.ReadFile(filepath.Join(dir, name+".current"))
			if ended(err) {
				continue
			}
			n, err = figure(b, err, 0)
			put(row, &row.Level, n, err, name+".current")
			counted := []string{"max"}
			if res == cgroupMem {
				counted = []string{"max", "oom", "oom_kill"}
				if stat, err := namedFigures(filepath.Join(dir, "memory.stat")); err == nil {
					cache := stat["active_file"] + stat["inactive_file"]
					row.ReclaimableBytes = &cache
				}
			}
			if events, err := namedFigures(filepath.Join(dir, name+".events")); err == nil {
				for _, c := range counted {
					if n, ok := events[c]; ok {
						row.Counters = append(row.Counters, &pb.NodeLimitCounter{Name: c, Value: n})
					}
				}
			}
			into.rows = append(into.rows, row)
		}
	}
	return out
}

// namedFigures reads a file of lines of a name and a number.
func namedFigures(path string) (map[string]uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for line := range strings.Lines(string(b)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if n, err := strconv.ParseUint(value, 10, 64); err == nil {
			out[name] = n
		}
	}
	return out, nil
}

type procAt struct {
	pid   int
	owner *pb.NodeOwner
}

// processes are the ones in the cgroups known now. hidden are in no pid namespace
// that ptop sees.
func (o *owners) processes() (out []procAt, hidden int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.root == "" {
		return nil, 0
	}
	for _, c := range o.byID {
		b, err := os.ReadFile(filepath.Join(o.root, c.owner.CgroupPath, "cgroup.procs"))
		if err != nil {
			continue // it is gone, or its processes are its parent's to list
		}
		for line := range strings.Lines(string(b)) {
			switch pid, err := strconv.Atoi(strings.TrimSpace(line)); {
			case err != nil:
			case pid == 0:
				hidden++
			default:
				out = append(out, procAt{pid, c.owner})
			}
		}
	}
	slices.SortFunc(out, func(a, b procAt) int { return cmp.Compare(a.pid, b.pid) })
	return out, hidden
}

// processes reads each process's descriptors, and the machine's files and threads
// with whose they are.
func (l *limitReader) processes(of []pb.NodeLimitResource, w *wanted) map[pb.NodeLimitResource]*limitReading {
	out := readingsOf(of)
	procs, hidden := l.owners.processes()
	for _, into := range out {
		if l.owners.root == "" {
			into.gap("the cgroup hierarchy cannot be read, and the processes are found by it")
		}
		if hidden > 0 {
			into.gap("%d processes are in no pid namespace of ptop's", hidden)
		}
	}
	files, threads := tallyBy{}, tallyBy{}
	var unknown int // processes whose descriptors could not be counted
	for _, p := range procs {
		dir := filepath.Join(l.proc, strconv.Itoa(p.pid))
		if into := out[nodeThreads]; into != nil {
			if n, err := threadsOf(dir); err == nil {
				threads.add(p.owner, n)
			} else if !ended(err) {
				into.gap("%s: the threads of some processes", errnoOf(err))
			}
		}
		fds := out[processFDs]
		if out[nodeFiles] == nil && (fds == nil || !w.owns(p.owner)) {
			continue
		}
		n, err := l.fds(filepath.Join(dir, "fd"))
		if ended(err) || err == nil && n == 0 { // a thread of the kernel's has none
			continue
		}
		if err != nil {
			unknown++
		}
		files.add(p.owner, n)
		if fds == nil || !w.owns(p.owner) {
			continue
		}
		row := &pb.NodeLimit{
			Scope: pb.NodeLimitScope_NODE_LIMIT_SCOPE_PROCESS, Owner: p.owner,
			CeilingFrom: "RLIMIT_NOFILE", Process: &pb.NodeProcess{Pid: uint32(p.pid)},
		}
		put(row, &row.Level, n, err, "fd")
		soft, err := softLimit(filepath.Join(dir, "limits"), "Max open files")
		if ended(err) {
			continue
		}
		put(row, &row.Ceiling, soft, err, "limits")
		fds.rows = append(fds.rows, row)
	}
	sys := func(name string, field int) (uint64, error) {
		b, err := os.ReadFile(filepath.Join(l.proc, name))
		return figure(b, err, field)
	}
	if into := out[nodeFiles]; into != nil {
		if unknown > 0 {
			into.gap("the descriptors of %d processes could not be counted: the consumers are short of them", unknown)
		}
		row := &pb.NodeLimit{Scope: scopeNode, Owner: machine, CeilingFrom: "fs.file-max"}
		n, err := sys("sys/fs/file-nr", 0)
		put(row, &row.Level, n, err, "fs.file-nr")
		n, err = sys("sys/fs/file-max", 0)
		put(row, &row.Ceiling, n, err, "fs.file-max")
		files.consume(row)
		into.rows = append(into.rows, row)
	}
	if into := out[nodeThreads]; into != nil {
		row := &pb.NodeLimit{Scope: scopeNode, Owner: machine}
		n, err := threadsNow(filepath.Join(l.proc, "loadavg"))
		put(row, &row.Level, n, err, "loadavg")
		most, err1 := sys("sys/kernel/threads-max", 0)
		pids, err2 := sys("sys/kernel/pid_max", 0)
		row.CeilingFrom = "kernel.threads-max"
		if err1 == nil && err2 == nil && pids < most {
			most, row.CeilingFrom = pids, "kernel.pid_max"
		}
		put(row, &row.Ceiling, most, errors.Join(err1, err2), "kernel.threads-max and kernel.pid_max")
		threads.consume(row)
		into.rows = append(into.rows, row)
	}
	return out
}

// countFDs counts a process's descriptors. From 6.2 the size of the directory, which
// was 0, is their number.
func countFDs(dir string) (uint64, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return 0, err
	}
	if n := fi.Size(); n > 0 {
		return uint64(n), nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	return uint64(len(names)), err
}

// softLimit reads a line of /proc/<pid>/limits: its name, the soft limit, the hard
// one and the unit.
func softLimit(path, name string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		if rest, ok := strings.CutPrefix(line, name); ok {
			return figure([]byte(rest), nil, 0)
		}
	}
	return 0, errors.New("no such line")
}

// threadsNow is the second number of loadavg's "3/1234".
func threadsNow(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	f := strings.Fields(string(b))
	if len(f) < 4 {
		return 0, errors.New("a short file")
	}
	_, all, _ := strings.Cut(f[3], "/")
	return strconv.ParseUint(all, 10, 64)
}

// threadsOf is num_threads of a process's stat, past the name in parentheses.
func threadsOf(dir string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, err
	}
	return figure(b[strings.LastIndexByte(string(b), ')')+1:], nil, 17)
}
