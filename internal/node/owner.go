package node

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/oom"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// owners says whose a cgroup id is. It learns a cgroup's path from the
// kernel's record of its creation, or from a walk of the hierarchy for the
// ones older than the recorder. An id with no path stays unresolved: it is
// reported, and never given to somebody else.
type owners struct {
	mu   sync.Mutex // the read loop's and the answers'
	oom  *oom.Judge // whose limit an OOM kill enforced; nil when nobody asks
	root string     // the cgroup2 mount; "" when it cannot be walked
	pods string     // the kubelet's log directory
	// v1: containers are in v1 hierarchies, and the id is the unified one's.
	// A path that names no container then says nothing.
	v1 bool

	full    *fullDisks // where a write was refused (#240)
	devices *devices   // names of the machine's own (#239)

	// Whose a network namespace is (#236).
	netnsOf      func(pid int) (ino uint32, started time.Duration, err error)
	sinceBoot    func() time.Duration
	netns        map[uint32]netnsClaim
	netnsAt      time.Duration // the last scan
	machineNetns uint32
	machineAddrs []netip.Addr

	mounts func(pid uint32) (tables [][]byte, its bool) // the process's table first; its: it could be read

	byID    map[uint64]*cgroup
	missing map[uint64]bool // walked for, and not there: gone before the walk
	walked  int             // cgroups the last walk found
	walkAt  time.Time
	podsAt  time.Time
	now     func() time.Time
}

type cgroup struct {
	owner *pb.NodeOwner
	seen  time.Time
}

const (
	// ownerGrace keeps a removed cgroup long enough for the records its
	// processes left in the kernel's ring.
	ownerGrace = time.Minute
	// podNameEvery bounds how often a pod with no name yet is looked up again.
	podNameEvery = time.Second
	// walkEvery bounds the walks ids with no path cause: one costs about as
	// much as a thousand events.
	walkEvery = time.Second
	// maxMissing bounds the ids remembered as gone.
	maxMissing = 1 << 16
)

// podLogs stands in for the kubelet's log directory.
var podLogs atomic.Pointer[string]

// PodLogsForSelftest makes the next recorders read pods' names in dir. The
// returned func undoes it.
func PodLogsForSelftest(dir string) func() {
	podLogs.Store(&dir)
	return func() { podLogs.Store(nil) }
}

// newOwners finds the host's cgroup hierarchy and the kubelet's log directory,
// through pid 1 where ptop can: in a container with the host's pid namespace,
// ptop's own mounts are the container's. The strings are what will stay
// unresolved, and why.
func newOwners() (*owners, []string) {
	o := &owners{pods: "/var/log/pods", devices: newDevices(), full: &fullDisks{read: machineMounts}, mounts: mountTables, netnsOf: netnsOf, sinceBoot: sinceBoot, byID: map[uint64]*cgroup{}, missing: map[uint64]bool{}, now: time.Now}
	var why string
	for _, proc := range []string{"/proc/1", "/proc/self"} {
		data, err := os.ReadFile(proc + "/mountinfo")
		if err != nil {
			why = err.Error()
			continue
		}
		mount, err := bpf.Cgroup2Mount(string(data))
		if err != nil {
			why = err.Error()
			continue
		}
		dir := proc + "/root" + mount
		// The hierarchy's root is kernfs's first node. Any other id is a
		// cgroup namespace's root, and paths from there name other cgroups.
		if ino, err := inode(dir); err != nil {
			why = err.Error()
			continue
		} else if ino != 1 {
			why = "the hierarchy mounted at " + mount + " is a cgroup namespace's, not the host's"
			continue
		}
		o.root, o.pods = dir, proc+"/root/var/log/pods"
		break
	}
	if dir := podLogs.Load(); dir != nil {
		o.pods = *dir
	}
	var gaps []string
	if o.root == "" {
		gaps = append(gaps, "cgroups older than the recorder stay unresolved: "+why)
	}
	if data, err := os.ReadFile("/proc/cgroups"); err == nil && usesCgroupV1(string(data)) {
		o.v1 = true
		gaps = append(gaps, "this host's containers are in cgroup v1 hierarchies, and events carry the unified one's id: most stay unresolved")
	}
	o.walk()
	return o, gaps
}

// usesCgroupV1 reports whether the pids or memory controller sits in a v1
// hierarchy: its hierarchy id in /proc/cgroups is not 0.
func usesCgroupV1(procCgroups string) bool {
	for line := range strings.Lines(procCgroups) {
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == "pids" || f[0] == "memory") && f[1] != "0" {
			return true
		}
	}
	return false
}

func inode(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return inodeOf(fi), nil
}

func inodeOf(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// walk reads every cgroup's id and path, and forgets the ones that are gone.
func (o *owners) walk() {
	now := o.now()
	for id, c := range o.byID {
		if now.Sub(c.seen) > ownerGrace {
			delete(o.byID, id)
			if o.oom != nil {
				o.oom.Forget(c.owner.CgroupPath)
			}
		}
	}
	if len(o.missing) > maxMissing {
		clear(o.missing)
	}
	o.walked, o.walkAt = 0, now
	if o.root != "" {
		_ = filepath.WalkDir(o.root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // removed under the walk
			}
			if !d.IsDir() {
				return nil
			}
			if fi, err := d.Info(); err == nil {
				o.walked++
				if id := inodeOf(fi); o.byID[id] == nil {
					o.learn(id, "/"+strings.Trim(strings.TrimPrefix(path, o.root), "/"))
				}
			}
			return nil
		})
	}
}

// made records a cgroup the kernel said it has just made.
func (o *owners) made(id uint64, path string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.learn(id, path)
	if o.oom != nil {
		o.oom.Fresh(path)
	}
}

// watchOOM reads every cgroup's OOM count, which a kill is judged against. An
// older cgroup found later has no reading before the kill, and its verdict is
// unknown.
func (o *owners) watchOOM() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.root == "" {
		return
	}
	o.oom = oom.New(o.root, func() uint64 { return uint64(sinceBoot()) })
	for _, c := range o.byID {
		o.oom.Baseline(c.owner.CgroupPath)
	}
}

// oomKill fills in whose limit killed a process of the cgroup id at boot, and
// returns whose that limit is.
func (o *owners) oomKill(id uint64, at time.Duration, k *pb.OomKillEvent) *pb.NodeOwner {
	victim := o.of(id)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.oom == nil || victim.CgroupPath == "" {
		return nil
	}
	v := o.oom.Judge(victim.CgroupPath, true, uint64(at))
	k.LimitCgroup, k.LimitBytes, k.GroupKill = v.LimitCgroup, v.LimitBytes, v.GroupKill
	if m := v.Memory; m != nil {
		k.Cgroup = &pb.OomCgroupMemory{Cgroup: m.Cgroup, AnonBytes: m.AnonBytes, FileBytes: m.FileBytes, ShmemBytes: m.ShmemBytes}
	}
	switch v.Scope {
	case oom.Cgroup:
		k.Scope = pb.OomScope_OOM_SCOPE_CGROUP
	case oom.Ancestor:
		k.Scope = pb.OomScope_OOM_SCOPE_ANCESTOR
	case oom.Global:
		k.Scope = pb.OomScope_OOM_SCOPE_GLOBAL
	}
	if v.LimitCgroup == "" {
		return nil
	}
	for _, c := range o.byID {
		if c.owner.CgroupPath == v.LimitCgroup {
			return c.owner
		}
	}
	return o.describe(0, v.LimitCgroup)
}

// refresh looks for the cgroups that are not known yet.
func (o *owners) refresh() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.walk()
}

// find returns an owner known now that ok accepts.
func (o *owners) find(ok func(*pb.NodeOwner) bool) *pb.NodeOwner {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, c := range o.byID {
		if ok(c.owner) {
			return c.owner
		}
	}
	return nil
}

// learn records a cgroup's path.
func (o *owners) learn(id uint64, path string) {
	o.byID[id] = &cgroup{owner: o.describe(id, path), seen: o.now()}
	delete(o.missing, id)
}

// of is the owner of the cgroup id.
func (o *owners) of(id uint64) *pb.NodeOwner {
	o.mu.Lock()
	defer o.mu.Unlock()
	unresolved := &pb.NodeOwner{Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED, CgroupId: id}
	if id == 0 {
		return unresolved
	}
	c := o.byID[id]
	// An id not found by a walk is gone, and ids are not reused. Forgetting
	// removed cgroups takes a walk too.
	since := o.now().Sub(o.walkAt)
	if c == nil && !o.missing[id] && since > walkEvery || len(o.byID) > 2*o.walked+1024 && since > ownerGrace {
		o.walk()
		if c = o.byID[id]; c == nil && o.root != "" {
			o.missing[id] = true
		}
	}
	if c == nil {
		return unresolved
	}
	now := o.now()
	c.seen = now
	if c.owner.PodUid != "" && c.owner.PodName == "" && now.Sub(o.podsAt) > podNameEvery {
		o.podsAt = now
		c.owner = o.describe(id, c.owner.CgroupPath)
	}
	return c.owner
}

// podInCgroup is a pod's uid in its cgroup's path: "pod<uid>", its dashes
// underscores under the systemd driver. A static pod's uid is a hash with
// neither.
var podInCgroup = regexp.MustCompile(`pod([0-9a-f]{8}([-_][0-9a-f]{4}){3}[-_][0-9a-f]{12}|[0-9a-f]{32})(\.slice)?(/|$)`)

func (o *owners) describe(id uint64, path string) *pb.NodeOwner {
	w := &pb.NodeOwner{CgroupId: id, CgroupPath: path, Attribution: pb.NodeAttribution_NODE_ATTRIBUTION_HOST}
	// A runtime with no container id is the runtime's own service.
	if runtime, cid := collector.ContainerOf(path); cid != "" {
		w.Runtime, w.ContainerId = runtime, cid
		w.Attribution = pb.NodeAttribution_NODE_ATTRIBUTION_CONTAINER
	}
	if m := podInCgroup.FindStringSubmatch(path); m != nil {
		w.Attribution = pb.NodeAttribution_NODE_ATTRIBUTION_POD
		w.PodUid = strings.ReplaceAll(m[1], "_", "-")
		w.PodNamespace, w.PodName = o.podName(w.PodUid)
		if w.ContainerId == strings.ReplaceAll(w.PodUid, "-", "") {
			w.Runtime, w.ContainerId = "", "" // a static pod's own cgroup
		}
	}
	if o.v1 && w.Attribution == pb.NodeAttribution_NODE_ATTRIBUTION_HOST {
		w.Attribution = pb.NodeAttribution_NODE_ATTRIBUTION_UNRESOLVED
	}
	return w
}

// podName reads a pod's namespace and name from the directory the kubelet
// makes for its logs before its first container: <namespace>_<name>_<uid>.
func (o *owners) podName(uid string) (namespace, name string) {
	entries, err := os.ReadDir(o.pods)
	if err != nil {
		return "", ""
	}
	for _, e := range entries {
		if f := strings.Split(e.Name(), "_"); len(f) == 3 && f[2] == uid {
			return f[0], f[1]
		}
	}
	return "", ""
}
