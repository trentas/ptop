package collector

import (
	"sort"
	"strconv"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// The offcpu probe's reasons, and how a wait gets one (#228). Build-tag-free:
// the table is what a reader has to trust, so it tests on every platform.

// OffCPUReason is what an asleep thread waited on.
type OffCPUReason uint8

const (
	// OffCPUUnclassified is a wait the classifier did not see begin.
	OffCPUUnclassified OffCPUReason = iota
	OffCPULock                      // a futex
	OffCPUDisk                      // the kernel accounts the sleep as I/O wait, or a file read or sync
	OffCPUNet                       // a socket call, or a read or write on a socket
	OffCPUPoll                      // poll, select, epoll: no one resource to name
	OffCPUSleep                     // a timer: nanosleep, clock_nanosleep
	OffCPUFault                     // a sleep outside any syscall: a page fault, reclaim
	OffCPUOther                     // anything else: a pipe, a stop, a child, a signal…
	offCPUReasons
)

var offCPUReasonNames = [offCPUReasons]string{"unclassified", "lock", "disk", "net", "poll", "sleep", "fault", "other"}

func (r OffCPUReason) String() string {
	if r < offCPUReasons {
		return offCPUReasonNames[r]
	}
	return "unclassified"
}

// OffCPUReasonsVersion versions offCPUReason. A wait moves to another reason
// only by a commit that says why, and that commit raises the version, so two
// captures compare reasons only under one version.
const OffCPUReasonsVersion = 1

// offCPUReason names the reason for a wait in syscall (by name; "" for none:
// a sleep outside a syscall), with the class of the fd a read or write waits
// on and what the kernel said about the sleep.
//
// The order is the table: a stop first, since a stopped thread waits on
// nobody's code; then a sleep outside a syscall, which on a user thread is a
// page fault's; then the kernel's own I/O wait flag, which io_schedule sets
// for a file read, a sync and a fault on a file alike; then the syscall.
func offCPUReason(syscall string, fdClass uint32, iowait, uninterruptible, stopped bool) OffCPUReason {
	switch {
	case stopped:
		return OffCPUOther
	case syscall == "":
		return OffCPUFault
	case iowait:
		return OffCPUDisk
	}
	switch syscall {
	case "futex", "futex_waitv", "futex_wait":
		return OffCPULock
	case "epoll_wait", "epoll_pwait", "epoll_pwait2", "poll", "ppoll", "select", "pselect6":
		return OffCPUPoll
	case "nanosleep", "clock_nanosleep":
		return OffCPUSleep
	case "accept", "accept4", "connect", "recvfrom", "recvmsg", "recvmmsg", "sendto", "sendmsg", "sendmmsg":
		return OffCPUNet
	case "fsync", "fdatasync", "sync_file_range", "sync", "syncfs", "msync":
		return OffCPUDisk
	case "read", "write", "readv", "writev", "pread64", "pwrite64", "preadv", "pwritev", "preadv2", "pwritev2":
		switch fdClass {
		case bpf.FdClassSocket:
			return OffCPUNet
		case bpf.FdClassFile:
			// A file read the kernel does not account as I/O wait: on a
			// lock in the filesystem when uninterruptible, on something
			// else (FUSE, NFS) otherwise.
			if uninterruptible {
				return OffCPUDisk
			}
		}
	}
	return OffCPUOther
}

// classReason is the reason and the syscall's name for a class the kernel
// recorded.
func classReason(c bpf.OffCPUClass, table []string) (OffCPUReason, string) {
	if c&bpf.OffCPUClassified == 0 || c == bpf.OffCPUClassFull {
		return OffCPUUnclassified, ""
	}
	name := ""
	if nr, ok := c.Syscall(); ok {
		name = syscallName(uint32(nr), table)
	}
	return offCPUReason(name, c.FDClass(), c.Has(bpf.OffCPUFlagIOWait),
		c.Has(bpf.OffCPUFlagUninterruptible), c.Has(bpf.OffCPUFlagStopped)), name
}

// offCPUFDClassName names the fd class a site waited on, "" for a wait that
// is not on one.
func offCPUFDClassName(c bpf.OffCPUClass) string {
	if fc := c.FDClass(); fc != 0 {
		return bpf.FdClassName(fc)
	}
	return ""
}

// pickOffCPUSite names the place a thread waited: the first frame of its
// leaf-first user stack that is not the wait's machinery. The leaf is the
// syscall wrapper every wait of its kind goes through, so it would name every
// read in the process alike (#107's trap). Past it: libc and the loader by
// module, and in a Go binary the runtime, the syscall packages and
// internal/poll by name, since the Go runtime and the application are one
// module. Finding nothing else (a Go netpoller parked in epoll_pwait, all
// runtime), the site is the address alone; the stack id still resolves it.
func pickOffCPUSite(frames []uint64, resolve func(uint64) symbol.Frame) lockSite {
	leaf := uint64(0)
	for _, f := range frames {
		if f == 0 {
			continue
		}
		if leaf == 0 {
			leaf = f
		}
		if resolve == nil {
			break
		}
		fr := resolve(f)
		if isLoaderModule(fr.Module) || isOffCPUInfraFunc(fr.Func) {
			continue
		}
		return lockSite{addr: f, frame: fr}
	}
	return lockSite{addr: leaf}
}

// isOffCPUInfraFunc reports whether a symbolized Go function is part of the
// machinery between the code that waits and the syscall.
func isOffCPUInfraFunc(name string) bool {
	if name == "" {
		return false
	}
	return isGoRuntimeFunc(name) ||
		strings.HasPrefix(name, "syscall.") ||
		strings.HasPrefix(name, "golang.org/x/sys/unix.") ||
		strings.HasPrefix(name, "internal/poll.") ||
		strings.HasPrefix(name, "internal/syscall/")
}

// parseProcSyscall reads /proc/<pid>/task/<tid>/syscall: the syscall a
// blocked thread is in and its first argument, or inSyscall false for one
// blocked outside a syscall ("-1 sp pc"). ok is false for a running thread
// ("running") or a line it cannot read.
func parseProcSyscall(line string) (nr int, arg0 uint64, inSyscall, ok bool) {
	f := strings.Fields(line)
	if len(f) == 0 || f[0] == "running" {
		return 0, 0, false, false
	}
	n, err := strconv.Atoi(f[0])
	if err != nil {
		return 0, 0, false, false
	}
	if n < 0 {
		return 0, 0, false, true
	}
	if len(f) < 2 {
		return 0, 0, false, false
	}
	a, err := strconv.ParseUint(strings.TrimPrefix(f[1], "0x"), 16, 64)
	if err != nil {
		return 0, 0, false, false
	}
	return n, a, true, true
}

// fdClassOfLink classifies an fd by its /proc/<pid>/fd link, the way
// file_class does by the inode: what the kernel prints for a socket, a pipe
// and an anonymous inode, and a path for the rest, which mode says. mode is
// the result of stat on the link, 0 when it failed.
func fdClassOfLink(link string, mode uint32) uint32 {
	switch {
	case strings.HasPrefix(link, "socket:"):
		return bpf.FdClassSocket
	case strings.HasPrefix(link, "pipe:"):
		return bpf.FdClassPipe
	case strings.HasPrefix(link, "anon_inode:"):
		return bpf.FdClassAnon
	case mode == 0:
		return 0
	}
	switch mode & 0o170000 {
	case 0o100000:
		return bpf.FdClassFile
	case 0o020000:
		return bpf.FdClassChar
	default:
		return bpf.FdClassOther
	}
}

// offCPURowOverflow stands for the row of the waits offcpu_sites had no room
// for, as bpf.OffCPUStackLost does for those with no stack of the kernel's.
const offCPURowOverflow int32 = -3

// offCPURow is the row that counted a copied wait. offcpu_sites never gives a
// row back, so a wait whose class overflowed and whose row is not there was
// counted in the overflow.
func offCPURow(row shareRow, r bpf.OffCPUReading) shareRow {
	class := bpf.OffCPUClass(row.scope)
	if row.stack >= 0 && r.Classes[class].OverflowCount > 0 {
		if _, ok := r.Sites[bpf.OffCPUSiteKey{Class: class, Stack: row.stack}]; !ok {
			row.stack = offCPURowOverflow
		}
	}
	return row
}

// offCPUFold is what foldOffCPU needs from the collector.
type offCPUFold struct {
	table []string // syscall names, by GOARCH
	// site resolves a stack id to its site. nil, or a site with no address,
	// leaves the stack a site of its own.
	site func(stack int32) lockSite
	// split divides a row among the full stacks its copies showed (#221), and
	// opened is the full stack of a wait still open, by its copy. end is how a
	// stack ended. nil leaves every wait with the kernel's stack.
	split   func(k bpf.OffCPUSiteKey, s bpf.OffCPUSiteStat) []sharePart
	opened  func(copy uint64) (int32, bool)
	end     func(stack int32) symbol.StackEnd
	listCap int
	// sinceAttach is each reason's time from threads asleep since before the
	// attach, read from /proc (cumulative).
	sinceAttach [offCPUReasons]uint64
	threads     int
}

// siteKey folds stacks that reach the same place for the same reason into
// one site: the address of the frame that names it, and the syscall. A stack
// with no address to name it by (no symbolizer) is a site of its own.
type siteKey struct {
	reason  OffCPUReason
	syscall string
	fdClass string
	addr    uint64
	stack   int32
}

// foldOffCPU turns the kernel's reading into the published value: classes
// into reasons, open waits added up to the reading, (class, stack) rows
// folded into sites by the frame that names them, ranked and cut.
func foldOffCPU(r bpf.OffCPUReading, f offCPUFold) OffCPU {
	var reasons [offCPUReasons]OffCPUReasonStat
	for i := range reasons {
		reasons[i].Reason = OffCPUReason(i)
	}
	out := OffCPU{Threads: f.threads}
	// The kernel's classes, in a fixed order so a fold is reproducible.
	classes := make([]bpf.OffCPUClass, 0, len(r.Classes))
	for c := range r.Classes {
		classes = append(classes, c)
	}
	sort.Slice(classes, func(i, j int) bool { return classes[i] < classes[j] })
	for _, c := range classes {
		st := r.Classes[c]
		reason, _ := classReason(c, f.table)
		rs := &reasons[reason]
		rs.Count += st.Count
		rs.SumNs += st.SumNs
		if st.Count > 0 {
			if rs.Buckets == nil {
				rs.Buckets = make([]uint64, bpf.OffCPUBuckets)
			}
			for i, n := range st.Bucket {
				rs.Buckets[i] += n
			}
		}
	}

	type acc struct {
		site      OffCPUSite
		bestStack int32
		bestNs    uint64
	}
	sites := map[siteKey]*acc{}
	add := func(c bpf.OffCPUClass, stack int32, count, ns, copies uint64) {
		reason, name := classReason(c, f.table)
		var ls lockSite
		if f.site != nil {
			ls = f.site(stack)
		}
		k := siteKey{reason: reason, syscall: name, fdClass: offCPUFDClassName(c), addr: ls.addr, stack: -1}
		if ls.addr == 0 {
			k.stack = stack
		}
		a := sites[k]
		if a == nil {
			a = &acc{site: OffCPUSite{
				Reason: reason, Syscall: name, FDClass: k.fdClass,
				Addr: ls.addr, Func: ls.frame.Func, File: ls.frame.File, Line: ls.frame.Line,
				Module: ls.frame.Module, Offset: ls.frame.Offset,
			}, bestStack: stack}
			sites[k] = a
		}
		a.site.Count += count
		a.site.SumNs += ns
		a.site.StackCopies += copies
		if ns > a.bestNs || (ns == a.bestNs && stack < a.bestStack) {
			a.bestNs, a.bestStack = ns, stack
		}
	}
	// The waits with no row: their copies can name them all the same (#221),
	// and what no copy accounts for is lost.
	for _, c := range classes {
		st := r.Classes[c]
		for _, x := range []struct {
			row       int32
			s         bpf.OffCPUSiteStat
			count, ns *uint64
		}{
			{bpf.OffCPUStackLost, bpf.OffCPUSiteStat{Count: st.LostCount, SumNs: st.LostNs}, &out.StackLostCount, &out.StackLostNs},
			{offCPURowOverflow, bpf.OffCPUSiteStat{Count: st.OverflowCount, SumNs: st.OverflowNs}, &out.SiteOverflowCount, &out.SiteOverflowNs},
		} {
			if x.s.Count == 0 {
				continue
			}
			parts := []sharePart{{stack: x.row, v: [shareMetrics]uint64{x.s.Count, x.s.SumNs}}}
			if f.split != nil {
				parts = f.split(bpf.OffCPUSiteKey{Class: c, Stack: x.row}, x.s)
			}
			for _, p := range parts {
				if p.stack < 0 {
					*x.count += p.v[0]
					*x.ns += p.v[1]
					continue
				}
				add(c, p.stack, p.v[0], p.v[1], p.copies)
			}
		}
	}
	keys := make([]bpf.OffCPUSiteKey, 0, len(r.Sites))
	for k := range r.Sites {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Class != keys[j].Class {
			return keys[i].Class < keys[j].Class
		}
		return keys[i].Stack < keys[j].Stack
	})
	for _, k := range keys {
		s := r.Sites[k]
		if f.split == nil {
			add(k.Class, k.Stack, s.Count, s.SumNs, 0)
			continue
		}
		for _, p := range f.split(k, s) {
			add(k.Class, p.stack, p.v[0], p.v[1], p.copies)
		}
	}
	// A wait still open counts up to the reading, in its reason and its site.
	for _, o := range r.Open {
		reason, _ := classReason(o.Class, f.table)
		reasons[reason].SumNs += o.Ns
		if o.Class&bpf.OffCPUClassified != 0 {
			stack, copies := o.Stack, uint64(0)
			if f.opened != nil && o.Copy != 0 {
				if full, ok := f.opened(o.Copy); ok {
					stack, copies = full, 1
				}
			}
			if stack >= 0 {
				add(o.Class, stack, 0, o.Ns, copies)
			}
		}
	}
	for i := range reasons {
		reasons[i].SumNs += f.sinceAttach[i]
		reasons[i].SinceAttachNs = f.sinceAttach[i]
		if reasons[i].SumNs > 0 || reasons[i].Count > 0 {
			out.Reasons = append(out.Reasons, reasons[i])
		}
	}

	all := make([]OffCPUSite, 0, len(sites))
	for _, a := range sites {
		a.site.StackID = a.bestStack
		if f.end != nil {
			a.site.StackEnd = f.end(a.bestStack)
		}
		all = append(all, a.site)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].SumNs != all[j].SumNs {
			return all[i].SumNs > all[j].SumNs
		}
		if all[i].Reason != all[j].Reason {
			return all[i].Reason < all[j].Reason
		}
		return all[i].StackID < all[j].StackID
	})
	out.TotalSites = len(all)
	n := len(all)
	if f.listCap > 0 && n > f.listCap {
		n = f.listCap
	}
	for _, s := range all[n:] {
		out.OmittedCount += s.Count
		out.OmittedNs += s.SumNs
	}
	out.Sites = all[:n]
	out.Partial = out.StackLostCount > 0 || out.SiteOverflowCount > 0
	return out
}

// isReadWrite is the read/write family: the calls whose wait depends on what
// their fd is.
func isReadWrite(name string) bool {
	switch name {
	case "read", "write", "readv", "writev", "pread64", "pwrite64", "preadv", "pwritev", "preadv2", "pwritev2":
		return true
	}
	return false
}
