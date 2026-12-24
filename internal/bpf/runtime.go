//go:build linux && ebpf

package bpf

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// CountRunTime has the kernel time every eBPF program on the machine until the
// returned Closer is closed. It costs each run of each one two clock reads, so
// it is for a time that ends.
func CountRunTime() (io.Closer, error) { return ebpf.EnableStats(unix.BPF_STATS_RUN_TIME) }

// ProgramTime is what the eBPF programs process pid holds have run for while
// the kernel timed them.
func ProgramTime(pid int) (total time.Duration) {
	files, _ := filepath.Glob("/proc/" + strconv.Itoa(pid) + "/fdinfo/*")
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var id string
		var ns int64
		for line := range strings.Lines(string(b)) {
			name, value, _ := strings.Cut(line, ":")
			switch value = strings.TrimSpace(value); name {
			case "prog_id":
				id = value
			case "run_time_ns":
				ns, _ = strconv.ParseInt(value, 10, 64)
			}
		}
		// A link's fdinfo names its program too, and has no time.
		if id != "" && ns > 0 && !seen[id] {
			seen[id] = true
			total += time.Duration(ns)
		}
	}
	return total
}
