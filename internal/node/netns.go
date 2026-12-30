package node

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// A connect to a port nobody listens on (#236) has no socket, and so no cgroup: the
// kernel says only the network namespace it was made to. The pod is then the one
// whose processes are in it. The kernel gives a namespace's number to the next one
// at once, so a process says whose it is only from its own start to the last time
// it was seen there.

// addrsEvery is how often the machine's own addresses are read again.
const addrsEvery = 5 * time.Second

// netnsClaim is a process that was in a network namespace, all the time from
// started to seen.
type netnsClaim struct {
	pid           int
	started, seen time.Duration // since the boot
	cgroup        uint64        // its pod's or container's; 0: more than one's
	rank          int
	path          string
}

// inNetns is the cgroup of the workload that has a network namespace at a time since
// the boot: a pod's own, a container's outside of one, or a service's. 0 is one that
// cannot be told.
func (o *owners) inNetns(ino uint32, at time.Duration) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ino == 0 || o.root == "" {
		return 0
	}
	if ino == o.machineNetns {
		id, _ := inode(o.root)
		return id
	}
	c, ok := o.netns[ino]
	if ok && c.started <= at {
		if at <= c.seen {
			return c.cgroup
		}
		now := o.sinceBoot()
		if n, started, err := o.netnsOf(c.pid); err == nil && n == ino && started == c.started {
			c.seen = now
			o.netns[ino] = c
			return c.cgroup
		}
	}
	if o.netnsAt < at { // nobody who was there by then has been missed
		o.scanNetns()
	}
	if c, ok = o.netns[ino]; ok && c.started <= at && at <= c.seen {
		return c.cgroup
	}
	return 0
}

// scanNetns finds a process of each network namespace. The caller holds mu.
func (o *owners) scanNetns() {
	// Before the processes are read: each was in its namespace after it.
	now := o.sinceBoot()
	o.netnsAt = now
	found := map[uint32]netnsClaim{}
	for _, c := range o.byID {
		procs, err := os.ReadFile(filepath.Join(o.root, c.owner.CgroupPath, "cgroup.procs"))
		if err != nil {
			continue // it is gone
		}
		for line := range strings.Lines(string(procs)) {
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || pid == 0 { // 0: in no namespace of ptop's
				continue
			}
			ino, started, err := o.netnsOf(pid)
			if err != nil || ino == o.machineNetns {
				continue
			}
			path, rank := workloadPath(c.owner)
			n := netnsClaim{pid: pid, started: started, seen: now, rank: rank, path: path}
			was, ok := found[ino]
			switch {
			case !ok || n.rank > was.rank:
			case n.rank < was.rank:
				continue
			case n.path != was.path: // two workloads share it
				if was.path = ""; n.started < was.started {
					was.pid, was.started = n.pid, n.started
				}
				n = was
			case cmp.Or(cmp.Compare(was.started, n.started), cmp.Compare(was.pid, n.pid)) <= 0:
				continue
			}
			found[ino] = n
		}
	}
	for ino, c := range found {
		if c.path != "" {
			c.cgroup = o.idOf(c.path)
		}
		found[ino] = c
	}
	o.netns = found
}

// idOf is the id of the cgroup at a path, learned if it is new. The caller holds mu.
func (o *owners) idOf(path string) uint64 {
	id, err := inode(filepath.Join(o.root, path))
	if err != nil {
		return 0
	}
	if o.byID[id] == nil {
		o.learn(id, path)
	}
	return id
}

// workloadPath is the cgroup of the pod or the container that a cgroup is of, or its
// own, and how much it says of whose a namespace is: a host's process can enter a
// container's, and a container's process a pod's.
func workloadPath(w *pb.NodeOwner) (path string, rank int) {
	if m := podInCgroup.FindStringIndex(w.CgroupPath); m != nil && w.PodUid != "" {
		return strings.TrimSuffix(w.CgroupPath[:m[1]], "/"), 2
	}
	if w.ContainerId == "" {
		return w.CgroupPath, 0
	}
	path = w.CgroupPath
	for up := path; ; {
		up = filepath.Dir(up)
		if _, cid := collector.ContainerOf(up); cid != w.ContainerId {
			return path, 1
		}
		path = up
	}
}

// watchAddrs tells the kernel's side which addresses are the machine's.
func (r *Recorder) watchAddrs(now time.Time) {
	r.mu.Lock()
	on := r.rings[failures] != nil
	r.mu.Unlock()
	if !on || now.Sub(r.addrsAt) < addrsEvery {
		return
	}
	r.addrsAt = now
	ns, addrs, err := r.opts.addrs()
	if err != nil {
		addrs = nil
	}
	r.owners.mu.Lock()
	r.owners.machineNetns, r.owners.machineAddrs = ns, addrs
	r.owners.mu.Unlock()
	if err1 := r.src.SetMachineAddrs(ns, addrs); err == nil {
		err = err1
	}
	if err != nil {
		r.addrsErr.Do(func() {
			fmt.Fprintf(os.Stderr, "[ptop] node: whether a refused client is on the machine is not known: %v\n", err)
		})
	}
}

// placeByNetns gives its workload to each row the kernel has a network namespace of
// and no cgroup. now: they are told as they are placed here. The caller holds aggMu.
func (r *Recorder) placeByNetns(rows []bpf.NodeAggregate, now bool) {
	for i := range rows {
		switch a := &rows[i]; a.Kind {
		case bpf.NodeNoListener:
			a.CgroupID = r.owners.inNetns(a.Listener.Netns, a.First)
		case bpf.NodeConntrackFull:
			a.CgroupID = r.owners.inNetns(a.Limit.Netns, a.First)
		case bpf.NodePacketDrop, bpf.NodePacketFreed:
			a.CgroupID = r.packetOf(a, now)
		}
	}
}

type addrReader func() (netns uint32, addrs []netip.Addr, err error)
