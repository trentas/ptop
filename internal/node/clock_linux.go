package node

import (
	"time"

	"golang.org/x/sys/unix"
)

// bootWall is when the machine booted, on the wall clock as it reads now: a
// bootWall is when the machine booted, on the wall clock. It is worked out from
// two clocks, and what happens between the two reads is its error, so the
// closest pair of a few is kept. The error is never forwards: an event would
// then be stamped after a dump that was asked for after it, and be left out.
func bootWall() time.Time {
	var boot time.Time
	closest := time.Duration(-1)
	for range 4 {
		var ts unix.Timespec
		before := time.Now()
		if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
			return time.Time{}
		}
		if took := time.Since(before); closest < 0 || took < closest {
			closest, boot = took, before.Round(0).Add(-time.Duration(ts.Nano()))
		}
	}
	return boot
}
