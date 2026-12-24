package node

import (
	"time"

	"golang.org/x/sys/unix"
)

// bootWall is when the machine booted, on the wall clock as it reads now: a
// clock that was stepped moves it.
func bootWall() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return time.Time{}
	}
	return time.Now().Round(0).Add(-time.Duration(ts.Nano()))
}
