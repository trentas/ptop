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

// TestJudgeErrorTableV1 pins every row of table version 1, and the pairs
// beside each row that the table must NOT cover.
func TestJudgeErrorTableV1(t *testing.T) {
	if ExpectedErrorsVersion != 1 {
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
		// ENOENT on a lookup needs the path's class (#245).
		{"openat", "ENOENT", "unclassified", false, ErrorUndetermined},
		{"openat", "ENOENT", "system", false, ErrorExpected},
		{"openat", "ENOENT", "volume", false, ErrorUnexpected},
		{"execve", "ENOENT", "unclassified", false, ErrorUndetermined},
		{"unlinkat", "ENOENT", "unclassified", false, ErrorUnexpected},
		{"openat", "EMFILE", "unclassified", false, ErrorUnexpected},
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
	cases := []struct{ syscall, fdClass, family, class string }{
		{"read", "pipe", "fd", "pipe"},
		{"connect", "socket", "fd", "socket"},
		{"read", "unknown", "fd", "unknown"}, // EBADF: no file at the fd
		{"clone", "", "process", "process"},
		{"wait4", "", "process", "process"},
		{"mmap", "", "memory", "memory"},
		{"brk", "", "memory", "memory"},
		{"openat", "", "path", "unclassified"},
		{"execve", "", "path", "unclassified"},
		{"epoll_pwait", "", "other", "unclassified"},
	}
	for _, c := range cases {
		f, cl := errorFamily(c.syscall, c.fdClass)
		if f != c.family || cl != c.class {
			t.Errorf("%s/%q: %s/%s, want %s/%s", c.syscall, c.fdClass, f, cl, c.family, c.class)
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
