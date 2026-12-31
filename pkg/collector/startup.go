package collector

import (
	"bytes"
	"cmp"
	"net/netip"
	"runtime"
	"slices"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// A command's start as a document (#243): what the startup probe read, with
// each wait in a category. Build-tag-free: the table and the sums test on every
// platform.

// The window a start is followed for.
const (
	StartupDefaultWindow = 2 * time.Minute
	StartupMaxWindow     = 10 * time.Minute
)

// startupWindow resolves SetConfig.StartupWindow.
func startupWindow(cfg SetConfig) time.Duration {
	if cfg.StartupWindow <= 0 {
		return StartupDefaultWindow
	}
	return min(cfg.StartupWindow, StartupMaxWindow)
}

// StartupCategoriesVersion versions chargeStartupWait. It is raised with
// OffCPUReasonsVersion too, whose table it begins from.
const StartupCategoriesVersion = 1

// chargeStartupWait adds a wait of class c to its category. It is the offcpu
// probe's reason (offCPUReason), but for what a start has to tell apart:
//
//   - a socket call on a socket that is not IPv4 or IPv6 waits for a process
//     of the machine, not for the network;
//   - a poll of one socket alone waits for its peer, as a read of it would;
//   - a listener with nobody calling waits for no dependency;
//   - a shell waits for what it runs.
func (t *StartupTime) chargeStartupWait(c bpf.OffCPUClass, table []string, ns uint64) {
	reason, syscall := classReason(c, table)
	other := &t.Other.Other
	switch reason {
	case OffCPUUnclassified:
		t.Unclassified += ns
		return
	case OffCPUSleep:
		t.Sleeping += ns
		return
	case OffCPUDisk:
		t.Disk += ns
		return
	case OffCPUNet, OffCPUPoll:
		switch {
		case c.Has(bpf.StartupWaitListening):
			other = &t.Other.Accept
		case c.Has(bpf.StartupWaitInet):
			t.Network += ns
			return
		case reason == OffCPUPoll:
			other = &t.Other.Poll
		default:
			other = &t.Other.LocalSocket
		}
	case OffCPULock:
		other = &t.Other.Lock
	case OffCPUFault:
		other = &t.Other.Fault
	case OffCPUOther:
		switch syscall {
		case "wait4", "waitid", "vfork", "clone", "clone3":
			if !c.Has(bpf.OffCPUFlagStopped) {
				other = &t.Other.Child
			}
		}
	}
	*other += ns
}

func (t *StartupTime) add(u StartupTime) {
	t.OnCPU += u.OnCPU
	t.Runnable += u.Runnable
	t.Sleeping += u.Sleeping
	t.Network += u.Network
	t.NetworkUnattributed += u.NetworkUnattributed
	t.Disk += u.Disk
	t.Unclassified += u.Unclassified
	t.Other.Lock += u.Other.Lock
	t.Other.Poll += u.Other.Poll
	t.Other.Fault += u.Other.Fault
	t.Other.Accept += u.Other.Accept
	t.Other.Child += u.Other.Child
	t.Other.LocalSocket += u.Other.LocalSocket
	t.Other.Other += u.Other.Other
}

// StartupOf is the document of a container's start, which node mode has read (#243).
func StartupOf(r bpf.StartupReading, limit time.Duration) Startup {
	return startupDocument(r, limit, syscallTable(runtime.GOARCH), DefaultListCap)
}

// startupDocument makes the document of r. At most listCap dependencies.
func startupDocument(r bpf.StartupReading, limit time.Duration, table []string, listCap int) Startup {
	w := r.Window
	t0 := w.MarkNs[0]
	d := Startup{
		End:             StartupDeadline,
		Duration:        time.Duration(r.EndNs - t0),
		Limit:           limit,
		Threads:         w.Threads,
		Execs:           w.Execs,
		SelfConnections: w.SelfAccepts,
		Lost: StartupLost{
			Threads: w.LostThreads, Dependencies: w.LostPeers, Milestones: w.LostMarks, Listens: w.LostListens, Files: w.LostFiles,
		},
	}

	// The phases first: each begins at a milestone, and they are read in the
	// program's order, which two milestones a few nanoseconds apart can swap.
	for i, m := range r.Marks {
		to := r.EndNs
		if i+1 < len(r.Marks) {
			to = r.Marks[i+1].TsNs
		}
		d.Milestones = append(d.Milestones, StartupMilestone{
			Kind: StartupMilestoneKind(m.Kind), Offset: time.Duration(m.TsNs - t0),
			PID: int(m.TGID), Comm: string(bytes.TrimRight(m.Comm[:], "\x00")), Port: m.Port,
		})
		d.Phases = append(d.Phases, StartupPhase{
			Milestone: i, Wall: time.Duration(max(int64(to-m.TsNs), 0)),
			Time: StartupTime{OnCPU: r.OnCPU[i], Runnable: r.Runnable[i], Unclassified: r.Unclassified[i]},
		})
	}
	for c, ns := range r.Waits {
		for i := range d.Phases {
			d.Phases[i].Time.chargeStartupWait(c, table, ns[i])
		}
	}

	// A wait on a TCP address the tree never connected to is on a connection
	// it was handed, or accepted: no dependency.
	type dep struct {
		StartupDependency
		blocked bpf.StartupPhases
	}
	var deps []dep
	for k, p := range r.Peers {
		const tcp = 6
		if k.Proto == tcp && p.Attempts == 0 {
			continue
		}
		ended := p.Established + p.Refused + p.TimedOut + p.Unreachable + p.Abandoned + p.Failed
		e := dep{blocked: p.Blocked, StartupDependency: StartupDependency{
			Address: netip.AddrPortFrom(netip.AddrFrom16(k.Addr).Unmap(), k.Port).String(), Protocol: "udp",
			Attempts: p.Attempts, Established: p.Established, Refused: p.Refused, TimedOut: p.TimedOut,
			Unreachable: p.Unreachable, Abandoned: p.Abandoned, Failed: p.Failed,
			Pending: p.Attempts - min(ended, p.Attempts), Reset: p.Reset, Retries: p.Retries,
			Connecting: time.Duration(p.ConnectNs), Waited: time.Duration(p.Blocked.Sum()),
			FirstOffset: time.Duration(p.FirstNs - min(t0, p.FirstNs)),
		}}
		if k.Proto == tcp {
			e.Protocol = "tcp"
		}
		deps = append(deps, e)
	}
	slices.SortFunc(deps, func(a, b dep) int {
		return cmp.Or(cmp.Compare(b.Waited, a.Waited), cmp.Compare(b.Connecting, a.Connecting),
			cmp.Compare(b.Attempts, a.Attempts), cmp.Compare(a.Address, b.Address))
	})
	for i := range d.Phases {
		ph := &d.Phases[i]
		var named uint64
		for n, e := range deps {
			named += e.blocked[i]
			if e.blocked[i] > 0 && n < listCap {
				ph.Peers = append(ph.Peers, StartupPeerWait{Address: e.Address, Wait: time.Duration(e.blocked[i])})
			}
		}
		slices.SortStableFunc(ph.Peers, func(a, b StartupPeerWait) int { return cmp.Compare(b.Wait, a.Wait) })
		ph.Time.NetworkUnattributed = ph.Time.Network - min(named, ph.Time.Network)
		d.Total.add(ph.Time)
	}
	for n, e := range deps {
		if n >= listCap {
			d.OmittedDependencies = len(deps) - listCap
			break
		}
		d.Dependencies = append(d.Dependencies, e.StartupDependency)
	}

	d.Files = startupFiles(r.Files)

	last := StartupMilestone{Offset: d.Duration}
	switch w.EndWhy {
	case bpf.StartupEndAccept:
		d.End = StartupAccepted
		last.Kind, last.Port = StartupMilestoneFirstAccept, uint16(w.EndPort)
		d.Milestones = append(d.Milestones, last)
		return d
	case bpf.StartupEndExit:
		d.End = StartupExited
		d.Exit = ExitStatusOfWait(uint32(w.ExitCode))
		last.Kind, last.PID = StartupMilestoneExit, int(w.Root)
		d.Milestones = append(d.Milestones, last)
	}
	d.NoAccept = StartupNoListener
	if w.Listens > 0 {
		d.NoAccept = StartupNoConnection
	}
	return d
}

// startupFiles is the opens and the bytes by class of path.
func startupFiles(rows map[bpf.StartupFile]bpf.StartupFileCount) (out []StartupFiles) {
	for _, class := range []uint8{bpf.PathClassSystem, bpf.PathClassVolume, bpf.PathClassOther, bpf.PathClassUnclassified} {
		f := StartupFiles{Class: bpf.PathClassName(class)}
		seen := false
		for k, n := range rows {
			if k.Class != class {
				continue
			}
			seen = true
			if k.Err == 0 {
				f.Opens, f.Read = n.Opens, n.Bytes
			} else {
				f.Failed = append(f.Failed, StartupOpenFailure{Errno: errnoName(int(k.Err)), Opens: n.Opens})
			}
		}
		slices.SortFunc(f.Failed, func(a, b StartupOpenFailure) int {
			return cmp.Or(cmp.Compare(b.Opens, a.Opens), cmp.Compare(a.Errno, b.Errno))
		})
		if seen {
			out = append(out, f)
		}
	}
	return out
}
