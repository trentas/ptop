package node

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// initPIDNamespace is the initial pid namespace's inode (PROC_PID_INIT_INO).
const initPIDNamespace = 0xEFFFFFFC

const userHZ = 100 // USER_HZ, on both architectures

// sameProcess checks that pid, as the kernel numbers it, names here the
// process it was at a time.
func sameProcess(pid uint32, at time.Time) error {
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil || st.Ino != initPIDNamespace {
		return errors.New("ptop does not run in the host's pid namespace, and cannot name the process")
	}
	f, err := statFields(int(pid))
	if err != nil || f[0] == "Z" || f[0] == "X" {
		return errProcessGone
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil {
		return fmt.Errorf("process %d: %w", pid, err)
	}
	if started := bootWall().Add(time.Duration(ticks) * time.Second / userHZ); started.After(at.Add(time.Second)) {
		return errProcessGone // the pid is another's now
	}
	return nil
}

// statFields are /proc/<pid>/stat's from the state on.
func statFields(pid int) ([]string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 22 {
		return nil, fmt.Errorf("process %d: a short stat", pid)
	}
	return f, nil
}

// processCost is the CPU and the resident memory of another process.
func processCost(pid int) (cpu time.Duration, rss uint64, ok bool) {
	f, err := statFields(pid)
	if err != nil {
		return 0, 0, false
	}
	user, err1 := strconv.ParseInt(f[11], 10, 64)
	system, err2 := strconv.ParseInt(f[12], 10, 64)
	pages, err3 := strconv.ParseUint(f[21], 10, 64)
	return time.Duration(user+system) * time.Second / userHZ, pages * uint64(os.Getpagesize()), errors.Join(err1, err2, err3) == nil
}
