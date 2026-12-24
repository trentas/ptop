package collector

import (
	"sort"
	"strconv"
)

// Failed syscalls (#242): naming, classing and judging the keys the kernel
// counts. Build-tag-free, so the table is tested on any host.

// ExpectedErrorsVersion is the version of the table of expected errors that
// judgeError applies. A pair moves in or out of the table only by a commit
// that says why, and that commit raises the version: a consumer comparing two
// captures compares their verdicts only at the same version.
//
// Version 1 is the table #242 proposed, as written:
//
//	read, write, accept, send, recv on a non-blocking fd  EAGAIN        readiness loop
//	connect on a non-blocking socket                      EINPROGRESS   asynchronous connect
//	futex                                                 ETIMEDOUT, EAGAIN  timed wait, lost race
//	open, stat, access, exec under search directories     ENOENT        PATH and library lookup
//	any call                                              EINTR         interrupted by a signal
//	wait4, waitid                                         ECHILD        reaper loop
//	ioctl                                                 ENOTTY        terminal probing
//
// Version 2 gives a path its class, which version 1 could not: "system" under
// SystemDirs, "volume" in a kubelet volume the target mounts, "other" for any
// other absolute path. So ENOENT on a search call under a system directory is
// expected and in a volume unexpected, where version 1 read every one
// undetermined. A relative path is still unclassified, and its ENOENT
// undetermined; so is an ENOENT under "other".
const ExpectedErrorsVersion = 2

// ErrorFamilies are the families of failed calls, and whether this lane gives
// each one a target class. A path's is its directory's, for an absolute path:
// a relative one is "unclassified". "other" is every call outside the four.
var (
	ClassifiedErrorFamilies   = []string{"fd", "process", "memory", "path"}
	UnclassifiedErrorFamilies = []string{"other"}
)

// errnoName is the kernel's name for errno n, from its own headers (#139's
// rule: generated from the kernel's table, never from expectations), "" for
// 0, and "errno_<n>" for a number the headers do not name. The fs events used
// a hand-picked list of thirteen before #242.
func errnoName(n int) string {
	if n == 0 {
		return ""
	}
	if n > 0 && n < len(errnoNames) && errnoNames[n] != "" {
		return errnoNames[n]
	}
	return "errno_" + strconv.Itoa(n)
}

// ErrnoName is errnoName, for node mode (#234).
func ErrnoName(n int) string { return errnoName(n) }

// networkKind is the network probe's kind for a failed call it also counts,
// from the connection's side (#236): the errnos a TCP connection's end leaves
// on its socket, on a call on a socket. The marks overlap, not identity: a
// non-blocking connect's failure is read with getsockopt and fails no call,
// one reset can fail several reads and writes, a UDP socket's refusal is not
// the TCP probe's, and a route the kernel refuses before any SYN fails connect
// with no network event. A consumer never adds a marked failure to the
// network probe's count.
func networkKind(syscall, errno, class string) string {
	if class != "socket" && syscall != "connect" {
		return ""
	}
	switch errno {
	case "ECONNREFUSED":
		return "refused"
	case "ECONNRESET", "EPIPE":
		return "reset"
	case "ETIMEDOUT":
		return "timeout"
	case "ENETUNREACH", "EHOSTUNREACH", "EHOSTDOWN", "ENONET":
		return "unreachable"
	}
	return ""
}

func nameSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// The families the collector assigns by name. The fd family is the kernel's:
// a key whose call acts on an fd carries the fd's class from the probe.
var (
	processCalls = nameSet(
		"clone", "clone3", "fork", "vfork", "wait4", "waitid",
		"kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo",
		"pidfd_open", "pidfd_send_signal", "pidfd_getfd",
		"prlimit64", "setrlimit", "setpgid", "setsid", "setpriority",
		"sched_setaffinity", "sched_setscheduler", "sched_setparam", "sched_setattr",
		"unshare", "setns", "ptrace", "prctl", "seccomp", "personality", "capset",
		"setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setgroups",
	)
	memoryCalls = nameSet(
		"mmap", "munmap", "mprotect", "pkey_mprotect", "mremap", "brk",
		"madvise", "process_madvise", "mlock", "mlock2", "munlock", "mlockall", "munlockall",
		"msync", "mincore", "mbind", "set_mempolicy", "get_mempolicy",
		"migrate_pages", "move_pages", "remap_file_pages", "memfd_secret",
	)
	pathCalls = nameSet(
		"open", "openat", "openat2", "creat",
		"stat", "lstat", "newfstatat", "statx", "statfs",
		"access", "faccessat", "faccessat2", "execve", "execveat",
		"unlink", "unlinkat", "rename", "renameat", "renameat2",
		"mkdir", "mkdirat", "rmdir", "readlink", "readlinkat",
		"chdir", "chroot", "chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat",
		"link", "linkat", "symlink", "symlinkat", "truncate", "mknod", "mknodat",
		"utimes", "utimensat", "futimesat",
		"getxattr", "lgetxattr", "setxattr", "lsetxattr", "listxattr", "llistxattr",
		"removexattr", "lremovexattr",
	)

	// readinessCalls return EAGAIN when a non-blocking fd is not ready.
	readinessCalls = nameSet(
		"read", "write", "readv", "writev", "pread64", "pwrite64",
		"accept", "accept4", "sendto", "recvfrom", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg",
	)
	// searchCalls look a name up, and ENOENT is how a search moves on.
	searchCalls = nameSet(
		"open", "openat", "openat2", "stat", "lstat", "newfstatat", "statx",
		"access", "faccessat", "faccessat2", "execve", "execveat",
	)
)

// errorFamily returns a failed call's family and target class. fdClass and
// pathClass are the probe's: "" for a call outside the fd family, and outside
// the path family.
func errorFamily(syscall, fdClass, pathClass string) (family, class string) {
	switch {
	case fdClass != "":
		return "fd", fdClass
	case pathClass != "":
		return "path", pathClass
	case processCalls[syscall]:
		return "process", "process"
	case memoryCalls[syscall]:
		return "memory", "memory"
	case pathCalls[syscall]:
		return "path", "unclassified"
	default:
		return "other", "unclassified"
	}
}

// judgeError applies table ExpectedErrorsVersion to one key.
func judgeError(syscall, errno, class string, nonblock bool) ErrorExpectation {
	switch {
	case errno == "EINTR":
		return ErrorExpected
	case errno == "EAGAIN" && readinessCalls[syscall]:
		// On a blocking fd, EAGAIN is a timeout (SO_RCVTIMEO, SO_SNDTIMEO).
		if nonblock {
			return ErrorExpected
		}
		return ErrorUnexpected
	case errno == "EINPROGRESS" && syscall == "connect":
		// A blocking connect returns it only when SO_SNDTIMEO ran out.
		if nonblock {
			return ErrorExpected
		}
		return ErrorUnexpected
	case syscall == "futex" && (errno == "ETIMEDOUT" || errno == "EAGAIN"):
		return ErrorExpected
	case errno == "ECHILD" && (syscall == "wait4" || syscall == "waitid"):
		return ErrorExpected
	case errno == "ENOTTY" && syscall == "ioctl":
		return ErrorExpected
	case errno == "ENOENT" && searchCalls[syscall]:
		// Expected under a search directory, a finding in a mounted volume.
		switch class {
		case "system":
			return ErrorExpected
		case "volume":
			return ErrorUnexpected
		}
		return ErrorUndetermined
	}
	return ErrorUnexpected
}

// sortFailures orders a syscall's failures by count, then by key, so a
// snapshot is deterministic.
func sortFailures(f []SyscallFailure) {
	sort.Slice(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Errno != b.Errno {
			return a.Errno < b.Errno
		}
		if a.Class != b.Class {
			return a.Class < b.Class
		}
		return !a.Nonblock && b.Nonblock
	})
}
