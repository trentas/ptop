package collector

import (
	"fmt"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

// What node mode does not know of a call it does not judge: the fd's flags, a
// path's directory, and the table of a 32-bit call.
func TestNodeSyscallFailure(t *testing.T) {
	table := []string{"read", "openat", "connect", "clone"}
	for _, c := range []struct {
		errno int32
		call  bpf.NodeSyscallCount
		want  string
	}{
		{11, bpf.NodeSyscallCount{Number: 0, OnFD: true, FD: "socket", Nonblock: true}, "read EAGAIN fd/socket expected"},
		{11, bpf.NodeSyscallCount{Number: 0, OnFD: true, FD: "socket"}, "read EAGAIN fd/socket unexpected"},
		{11, bpf.NodeSyscallCount{Number: 0, OnFD: true}, "read EAGAIN fd/unclassified undetermined"},
		{5, bpf.NodeSyscallCount{Number: 0, OnFD: true}, "read EIO fd/unclassified unexpected"},
		{4, bpf.NodeSyscallCount{Number: 0, OnFD: true}, "read EINTR fd/unclassified expected"},
		{115, bpf.NodeSyscallCount{Number: 2, OnFD: true}, "connect EINPROGRESS fd/unclassified undetermined"},
		{111, bpf.NodeSyscallCount{Number: 2, OnFD: true}, "connect ECONNREFUSED fd/unclassified unexpected refused"},
		{2, bpf.NodeSyscallCount{Number: 1}, "openat ENOENT path/unclassified undetermined"},
		{13, bpf.NodeSyscallCount{Number: 1}, "openat EACCES path/unclassified unexpected"},
		{11, bpf.NodeSyscallCount{Number: 3}, "clone EAGAIN process/process unexpected"},
		{2, bpf.NodeSyscallCount{Number: 1, Compat: true}, "compat_1 ENOENT other/unclassified undetermined"},
	} {
		name, f := nodeSyscallFailure(c.errno, c.call, table)
		got := fmt.Sprintf("%s %s %s/%s %s", name, f.ErrnoName, f.Family, f.Class,
			map[ErrorExpectation]string{ErrorUndetermined: "undetermined", ErrorUnexpected: "unexpected", ErrorExpected: "expected"}[f.Verdict])
		if f.NetworkKind != "" {
			got += " " + f.NetworkKind
		}
		if got != c.want {
			t.Errorf("got %s, want %s", got, c.want)
		}
	}
}
