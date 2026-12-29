package collector

import (
	"runtime"
	"slices"
	"strconv"

	"github.com/trentas/ptop/internal/bpf"
)

// Failed syscalls of every process on the machine (#242), named, classed and
// judged as a target's are.

// NodeSyscallFailure is a failed call as node mode counts it, with no count and
// no times. A path's class is not known there: which paths are in a volume is
// each container's own. Nor is a 32-bit call's name, whose number is of another
// table.
func NodeSyscallFailure(errno int32, c bpf.NodeSyscallCount) (syscall string, f SyscallFailure) {
	return nodeSyscallFailure(errno, c, syscallTable(runtime.GOARCH))
}

func nodeSyscallFailure(errno int32, c bpf.NodeSyscallCount, table []string) (string, SyscallFailure) {
	f := SyscallFailure{Errno: int(errno), ErrnoName: errnoName(int(errno)), Nonblock: c.Nonblock}
	if c.Compat {
		f.Family, f.Class = "other", "unclassified"
		return "compat_" + strconv.FormatUint(uint64(c.Number), 10), f
	}
	name := syscallName(c.Number, table)
	f.Family, f.Class = errorFamily(name, c.FD, "")
	if c.OnFD && c.FD == "" {
		f.Family, f.Class = "fd", "unclassified"
	}
	f.Verdict = judgeError(name, f.ErrnoName, f.Class, c.Nonblock)
	if f.Class == "unclassified" && f.Family == "fd" && f.Verdict == ErrorUnexpected &&
		judgeError(name, f.ErrnoName, f.Class, true) == ErrorExpected {
		f.Verdict = ErrorUndetermined // whether the fd was non-blocking decides it
	}
	f.NetworkKind = networkKind(name, f.ErrnoName, f.Class)
	return name, f
}

// NodeErrorFamilies are ClassifiedErrorFamilies and UnclassifiedErrorFamilies,
// of node mode. args: the kernel gives a failed call's arguments.
func NodeErrorFamilies(args bool) (classified, unclassified []string) {
	if args {
		return []string{"fd", "process", "memory"}, []string{"path", "other"}
	}
	return []string{"process", "memory"}, []string{"fd", "path", "other"}
}

// KnownErrno reports whether the kernel's headers name an errno so.
func KnownErrno(name string) bool { return name != "" && slices.Contains(errnoNames[:], name) }
