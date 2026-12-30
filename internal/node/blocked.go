package node

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The blocked_wait trigger (#235): a thread or a connection of a workload has
// waited too long. No event says so, since a hang is what does not happen. So the
// processes a trigger is armed on, and no other, are read once a second.

const (
	blockedEvery = time.Second
	// blockedShare is the most of a core the looks may take: one that takes d is
	// followed by the next only blockedShare × d later.
	blockedShare = 100
	// maxWaitProcesses bounds what one trigger reads at each look.
	maxWaitProcesses = 256
	maxBlockedSecs   = 3600
)

// waitScanner is the kernel's side: *collector.LongWaitScanner.
type waitScanner interface {
	Track(want collector.LongWaitKind, min time.Duration) *collector.LongWaitTracker
	Scan(*collector.LongWaitTracker, map[uint64][]int) map[uint64]collector.LongWaitScan
	Close() error
}

func openWaitScanner() (waitScanner, error) {
	s, err := collector.OpenLongWaitScanner()
	if err != nil { // not a nil *LongWaitScanner in an interface
		return nil, err
	}
	return s, nil
}

var blockedKinds = map[pb.NodeBlockedWaitKind]collector.LongWaitKind{
	pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_ANY:    collector.LongWaitAny,
	pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_LOCK:   collector.LongWaitLock,
	pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_SOCKET: collector.LongWaitSocket,
	pb.NodeBlockedWaitKind_NODE_BLOCKED_WAIT_KIND_DISK:   collector.LongWaitDisk,
}

// waitGroups are the processes of the cgroups a trigger is armed on, by
// cgroup; and how many were left out.
func (r *Recorder) waitGroups(a *armed) (of map[uint64]*pb.NodeOwner, pids map[uint64][]int, left int) {
	list, root := r.owners.dirs(a.mine)
	of, pids = map[uint64]*pb.NodeOwner{}, map[uint64][]int{}
	n := 0
	for _, o := range list {
		text, err := os.ReadFile(filepath.Join(root, o.CgroupPath, "cgroup.procs"))
		if err != nil {
			continue // it is gone
		}
		for line := range strings.Lines(string(text)) {
			pid, err := strconv.Atoi(strings.TrimSpace(line))
			if err != nil || pid == 0 || n == maxWaitProcesses { // 0: in no namespace of ptop's
				left++
				continue
			}
			n++
			of[o.CgroupId] = o
			pids[o.CgroupId] = append(pids[o.CgroupId], pid)
		}
	}
	return of, pids, left
}

// checkBlocked refuses a trigger whose scope cannot be read, and takes its first
// look. The caller holds armMu.
func (r *Recorder) checkBlocked(a *armed) *Refusal {
	r.owners.refresh()
	if _, root := r.owners.dirs(a.mine); root == "" || r.owners.v1 {
		return refuse("UNSUPPORTED_KERNEL", "a workload's processes are read from cgroup v2, and this node's containers are not in it, or it cannot be read")
	}
	if err := hostPIDs(); err != nil {
		return refuse("UNSUPPORTED_KERNEL", "%v", err)
	}
	if _, _, left := r.waitGroups(a); left > 0 {
		return refuse("INVALID_PARAMETER", "it has %d processes more than the %d blocked_wait reads", left, maxWaitProcesses)
	}
	if r.scanner == nil {
		s, err := r.opts.waits()
		if err != nil {
			return refuse("UNSUPPORTED_KERNEL", "%v", err)
		}
		r.scanner = s
	}
	a.waiting = r.scanner.Track(blockedKinds[a.t.BlockedWait], time.Duration(a.t.BlockedSeconds)*time.Second)
	r.lookBlocked(a, r.clock.now())
	return nil
}

// dropScanner unloads the programs once no trigger needs them. The caller holds
// armMu.
func (r *Recorder) dropScanner() {
	r.mu.Lock()
	needed := slices.ContainsFunc(r.armed, func(a *armed) bool { return a.waiting != nil })
	r.mu.Unlock()
	if r.scanner != nil && !needed {
		_ = r.scanner.Close()
		r.scanner = nil
	}
}

// lookBlocked reads a trigger's processes, and returns the longest wait it has
// not fired for.
func (r *Recorder) lookBlocked(a *armed, now time.Time) *pb.NodeEvent {
	of, pids, left := r.waitGroups(a)
	status := &pb.NodeWaitScan{Time: timestamppb.New(now), IntervalNs: uint64(max(r.blockedGap, blockedEvery)), UnreadProcesses: uint32(left)}
	var (
		found  collector.LongWaitSum
		kind   collector.LongWaitKind
		cgroup uint64
	)
	for id, scan := range r.scanner.Scan(a.waiting, pids) {
		status.Processes += uint32(len(pids[id]) - scan.Unread)
		status.UnreadProcesses += uint32(scan.Unread)
		status.Threads += uint32(scan.Threads)
		status.Undetermined += uint32(scan.Undetermined)
		for k, s := range scan.Kinds {
			if s.New && s.Longest > found.Longest {
				found, kind, cgroup = s, k, id
			}
		}
	}
	r.mu.Lock()
	a.scan = status
	r.mu.Unlock()
	if kind == 0 {
		return nil
	}
	w := &pb.NodeBlockedWait{
		LongestNs: uint64(found.Longest), Threads: uint32(found.Threads), Connections: uint32(found.Connections), Thread: utf8(found.Thread),
	}
	for wire, k := range blockedKinds {
		if k == kind {
			w.Kind = wire
		}
	}
	return &pb.NodeEvent{
		Time: timestamppb.New(now), Kind: pb.NodeEventKind_NODE_EVENT_KIND_BLOCKED_WAIT, Owner: of[cgroup],
		Process: processNow(found.PID), Detail: &pb.NodeEvent_BlockedWait{BlockedWait: w},
	}
}

// watchBlocked fires the blocked_wait triggers. The caller holds armMu.
func (r *Recorder) watchBlocked(now time.Time) {
	if r.scanner == nil || now.Before(r.blockedNext) {
		return
	}
	r.mu.Lock()
	var due []*armed
	for _, a := range r.armed {
		// In its cool-down too: a wait is timed from look to look.
		if a.waiting != nil && !a.exhausted() {
			due = append(due, a)
		}
	}
	r.mu.Unlock()
	began := time.Now()
	for _, a := range due {
		ev := r.lookBlocked(a, now)
		if ev == nil {
			continue
		}
		r.mu.Lock()
		if a.waits(now, 0) {
			select {
			case <-r.stop:
			default:
				a.waiting.Told() // the next fire is for a wait of its own
				r.fire(a, ev, now)
			}
		}
		r.mu.Unlock()
	}
	r.blockedGap = blockedShare * time.Since(began)
	r.mu.Lock()
	for _, a := range due { // the next look is that far, and not as the one before was
		scan := proto.Clone(a.scan).(*pb.NodeWaitScan) // a client may be reading that one
		scan.IntervalNs = uint64(max(r.blockedGap, blockedEvery))
		a.scan = scan
	}
	r.mu.Unlock()
	// Short of the gap by half a tick: the ticks are not exact.
	r.blockedNext = now.Add(r.blockedGap - blockedEvery/2)
}

var errNotHostPIDs = errors.New("ptop does not run in the host's pid namespace, and cannot name the process")
