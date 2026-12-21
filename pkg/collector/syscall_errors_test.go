package collector

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestErrnoNamesCoverKernelHeaders reads the kernel's errno headers back, as
// TestSyscallNamesCoverKernelTables reads the syscall tables: an errno the
// kernel names cannot go unnamed, and the table names nothing it does not.
func TestErrnoNamesCoverKernelHeaders(t *testing.T) {
	want := map[int]string{}
	for _, f := range []string{"errno-base.h", "errno.h"} {
		fh, err := os.Open(filepath.Join("..", "..", "internal", "syscalltbl", f))
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 || fields[0] != "#define" || !strings.HasPrefix(fields[1], "E") {
				continue
			}
			if nr, err := strconv.Atoi(fields[2]); err == nil {
				if _, dup := want[nr]; !dup {
					want[nr] = fields[1]
				}
			}
		}
		fh.Close()
	}
	if len(want) < 130 {
		t.Fatalf("only %d errnos parsed: wrong files?", len(want))
	}
	for nr, name := range want {
		if got := errnoName(nr); got != name {
			t.Errorf("errno %d = %q, the kernel's header says %q", nr, got, name)
		}
	}
	for nr, name := range errnoNames {
		if name != "" && want[nr] != name {
			t.Errorf("errno %d = %q, which the kernel's headers do not define", nr, name)
		}
	}
}

// TestJudgeErrorTable pins every row of table version 2, and the pairs
// beside each row that the table must NOT cover.
func TestJudgeErrorTable(t *testing.T) {
	if ExpectedErrorsVersion != 2 {
		t.Fatalf("the table is version %d: a new version needs its own rows here", ExpectedErrorsVersion)
	}
	cases := []struct {
		syscall, errno, class string
		nonblock              bool
		want                  ErrorExpectation
	}{
		// A readiness loop on a non-blocking fd; on a blocking one, a timeout.
		{"read", "EAGAIN", "socket", true, ErrorExpected},
		{"read", "EAGAIN", "socket", false, ErrorUnexpected},
		{"recvfrom", "EAGAIN", "socket", true, ErrorExpected},
		{"accept4", "EAGAIN", "socket", true, ErrorExpected},
		{"write", "EAGAIN", "pipe", true, ErrorExpected},
		// EAGAIN from a call outside the readiness set is not a readiness loop.
		{"clone", "EAGAIN", "process", false, ErrorUnexpected},
		{"connect", "EINPROGRESS", "socket", true, ErrorExpected},
		{"connect", "EINPROGRESS", "socket", false, ErrorUnexpected},
		{"connect", "ECONNREFUSED", "socket", true, ErrorUnexpected},
		{"futex", "ETIMEDOUT", "unclassified", false, ErrorExpected},
		{"futex", "EAGAIN", "unclassified", false, ErrorExpected},
		{"futex", "EINVAL", "unclassified", false, ErrorUnexpected},
		// ENOENT on a lookup is decided by the path's class: a search moves
		// on under a system directory, and a volume's missing file is a
		// finding. Anywhere else, and for a relative path, nothing says.
		{"openat", "ENOENT", "unclassified", false, ErrorUndetermined},
		{"openat", "ENOENT", "other", false, ErrorUndetermined},
		{"openat", "ENOENT", "system", false, ErrorExpected},
		{"openat", "ENOENT", "volume", false, ErrorUnexpected},
		{"newfstatat", "ENOENT", "system", false, ErrorExpected},
		{"execve", "ENOENT", "system", false, ErrorExpected},
		{"execve", "ENOENT", "unclassified", false, ErrorUndetermined},
		// Not a search: removing what is not there.
		{"unlinkat", "ENOENT", "unclassified", false, ErrorUnexpected},
		{"unlinkat", "ENOENT", "system", false, ErrorUnexpected},
		{"openat", "EACCES", "system", false, ErrorUnexpected},
		{"openat", "EACCES", "volume", false, ErrorUnexpected},
		{"openat", "EMFILE", "system", false, ErrorUnexpected},
		{"read", "EINTR", "pipe", false, ErrorExpected},
		{"epoll_pwait", "EINTR", "unclassified", false, ErrorExpected},
		{"wait4", "ECHILD", "process", false, ErrorExpected},
		{"kill", "ECHILD", "process", false, ErrorUnexpected},
		{"ioctl", "ENOTTY", "char", false, ErrorExpected},
		{"ioctl", "EINVAL", "char", false, ErrorUnexpected},
		{"write", "ENOSPC", "file", false, ErrorUnexpected},
	}
	for _, c := range cases {
		if got := judgeError(c.syscall, c.errno, c.class, c.nonblock); got != c.want {
			t.Errorf("%s %s %s nonblock=%v: %v, want %v", c.syscall, c.errno, c.class, c.nonblock, got, c.want)
		}
	}
}

func TestErrorFamily(t *testing.T) {
	cases := []struct{ syscall, fdClass, pathClass, family, class string }{
		{"read", "pipe", "", "fd", "pipe"},
		{"connect", "socket", "", "fd", "socket"},
		{"read", "unknown", "", "fd", "unknown"}, // EBADF: no file at the fd
		{"clone", "", "", "process", "process"},
		{"wait4", "", "", "process", "process"},
		{"mmap", "", "", "memory", "memory"},
		{"brk", "", "", "memory", "memory"},
		{"openat", "", "system", "path", "system"},
		{"openat", "", "volume", "path", "volume"},
		{"openat", "", "other", "path", "other"},
		{"openat", "", "unclassified", "path", "unclassified"},
		// A key the probe did not class: an object older than the path
		// classes.
		{"openat", "", "", "path", "unclassified"},
		{"execve", "", "", "path", "unclassified"},
		{"epoll_pwait", "", "", "other", "unclassified"},
	}
	for _, c := range cases {
		f, cl := errorFamily(c.syscall, c.fdClass, c.pathClass)
		if f != c.family || cl != c.class {
			t.Errorf("%s/%q/%q: %s/%s, want %s/%s", c.syscall, c.fdClass, c.pathClass, f, cl, c.family, c.class)
		}
	}
}

func TestSortFailures(t *testing.T) {
	f := []SyscallFailure{
		{Errno: 11, Class: "socket", Nonblock: true, Count: 3},
		{Errno: 4, Class: "pipe", Count: 9},
		{Errno: 11, Class: "socket", Count: 3},
		{Errno: 2, Class: "unclassified", Count: 3},
	}
	sortFailures(f)
	got := ""
	for _, e := range f {
		got += fmt.Sprintf("%d/%s/%v ", e.Errno, e.Class, e.Nonblock)
	}
	if want := "4/pipe/false 2/unclassified/false 11/socket/false 11/socket/true "; got != want {
		t.Errorf("order %q, want %q", got, want)
	}
}

// A failed call the network probe also counts says so (#236), so a consumer
// adding the two views of one failure is told not to.
func TestNetworkKindMarksTheOverlap(t *testing.T) {
	for _, c := range []struct{ syscall, errno, class, want string }{
		{"connect", "ECONNREFUSED", "socket", "refused"},
		{"connect", "ETIMEDOUT", "socket", "timeout"},
		{"connect", "EHOSTUNREACH", "unclassified", "unreachable"},
		{"read", "ECONNRESET", "socket", "reset"},
		{"write", "EPIPE", "socket", "reset"},
		{"sendto", "ENETUNREACH", "socket", "unreachable"},
		// Not the network probe's: a pipe's EPIPE, a socket's readiness loop.
		{"write", "EPIPE", "pipe", ""},
		{"read", "EAGAIN", "socket", ""},
		{"openat", "ETIMEDOUT", "other", ""},
	} {
		if got := networkKind(c.syscall, c.errno, c.class); got != c.want {
			t.Errorf("%s %s on %s: %q, want %q", c.syscall, c.errno, c.class, got, c.want)
		}
	}
}
