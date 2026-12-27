package node

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// The throttled trigger (#235): the CPU quota of a workload's cgroups ran out
// in so many of its periods. The kernel counts both, so it is read once a
// second, of the cgroups a trigger is armed on and no other.

const (
	throttleWindow = 10 * time.Second
	// minPeriods is two seconds of the usual period of 100ms. The kernel counts
	// none while a cgroup is idle: fewer say little of a share.
	minPeriods = 20
	// maxThrottleCgroups bounds what one trigger reads each second.
	maxThrottleCgroups = 64
)

// bandwidth is a cgroup's cpu.stat, since it was made.
type bandwidth struct {
	at                 time.Time
	periods, throttled uint64
	usec               uint64
}

func readBandwidth(dir string) (b bandwidth, ok bool) {
	text, err := os.ReadFile(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return b, false
	}
	for line := range strings.Lines(string(text)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			continue
		}
		switch name {
		case "nr_periods":
			b.periods, ok = n, true
		case "nr_throttled":
			b.throttled = n
		case "throttled_usec":
			b.usec = n
		}
	}
	return b, ok
}

// hasQuota reports whether a cgroup has a CPU quota of its own.
func hasQuota(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
	return err == nil && !strings.HasPrefix(string(b), "max")
}

// dirs are the cgroups known now that mine accepts, by id.
func (o *owners) dirs(mine func(*pb.NodeOwner) bool) (out []*pb.NodeOwner, root string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.root == "" {
		return nil, ""
	}
	for _, c := range o.byID {
		if mine(c.owner) {
			out = append(out, c.owner)
		}
	}
	slices.SortFunc(out, func(a, b *pb.NodeOwner) int { return cmp.Compare(a.CgroupPath, b.CgroupPath) })
	return out, o.root
}

// checkThrottled refuses a trigger that could only wait: on cgroups with no
// quota, or on too many to read.
func (r *Recorder) checkThrottled(a *armed) *Refusal {
	r.owners.refresh()
	of, root := r.owners.dirs(a.mine)
	if root == "" || r.owners.v1 {
		return refuse("UNSUPPORTED_KERNEL", "a CPU limit is read from cgroup v2, and this node's containers are not in it, or it cannot be read")
	}
	if len(of) > maxThrottleCgroups {
		return refuse("INVALID_PARAMETER", "it has %d cgroups, and throttled reads %d at most", len(of), maxThrottleCgroups)
	}
	if !slices.ContainsFunc(of, func(o *pb.NodeOwner) bool { return hasQuota(filepath.Join(root, o.CgroupPath)) }) {
		return refuse("INVALID_PARAMETER", "none of its cgroups has a CPU limit (cpu.max)")
	}
	a.quota = map[uint64][]bandwidth{}
	r.sampleThrottled(a, r.clock.now()) // what came before it was armed is not its
	return nil
}

// sampleThrottled reads the counters of a trigger's cgroups, and returns the
// first that was throttled in enough of its periods.
func (r *Recorder) sampleThrottled(a *armed, now time.Time) *pb.NodeEvent {
	of, root := r.owners.dirs(a.mine)
	was := a.quota
	a.quota = make(map[uint64][]bandwidth, len(of))
	var over *pb.NodeEvent
	for _, o := range of[:min(len(of), maxThrottleCgroups)] {
		b, ok := readBandwidth(filepath.Join(root, o.CgroupPath))
		if !ok {
			continue
		}
		b.at = now
		samples := append(was[o.CgroupId], b)
		for len(samples) > 1 && now.Sub(samples[1].at) >= throttleWindow {
			samples = samples[1:]
		}
		a.quota[o.CgroupId] = samples
		first := samples[0]
		if b.periods < first.periods+minPeriods || over != nil {
			continue
		}
		periods, throttled := b.periods-first.periods, b.throttled-first.throttled
		if throttled*100 < periods*uint64(a.t.ThrottledPercent) {
			continue
		}
		over = &pb.NodeEvent{
			Time: timestamppb.New(now), Kind: pb.NodeEventKind_NODE_EVENT_KIND_THROTTLED, Owner: o,
			Detail: &pb.NodeEvent_Throttled{Throttled: &pb.NodeThrottled{
				Since: timestamppb.New(first.at), Periods: periods, ThrottledPeriods: throttled, ThrottledNs: (b.usec - first.usec) * 1000,
			}},
		}
	}
	return over
}

// watchThrottled fires the throttled triggers. The caller holds armMu.
func (r *Recorder) watchThrottled(now time.Time) {
	r.mu.Lock()
	var due []*armed
	for _, a := range r.armed {
		if a.quota != nil && a.waits(now, 0) {
			due = append(due, a)
		}
	}
	r.mu.Unlock()
	for _, a := range due {
		ev := r.sampleThrottled(a, now)
		if ev == nil {
			continue
		}
		clear(a.quota) // the next fire is for what comes next
		r.mu.Lock()
		select {
		case <-r.stop:
		default:
			r.fire(a, ev, now)
		}
		r.mu.Unlock()
	}
}
