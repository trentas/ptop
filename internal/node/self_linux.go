package node

import (
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// self is ptop's own CPU time so far and its resident memory.
func self() (cpu time.Duration, rss uint64, ok bool) {
	var ru unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &ru) != nil {
		return 0, 0, false
	}
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, 0, false
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0, 0, false
	}
	pages, err := strconv.ParseUint(f[1], 10, 64)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), pages * uint64(os.Getpagesize()), err == nil
}
