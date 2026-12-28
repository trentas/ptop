//go:build !linux || !ebpf

package collector

import (
	"errors"
	"time"
)

// LongWaitScanner reads the processes of trackers. One goroutine at a time.
type LongWaitScanner struct{}

func OpenLongWaitScanner() (*LongWaitScanner, error) {
	return nil, errors.New("the waits iterators are not available in this build")
}

func (*LongWaitScanner) Track(want LongWaitKind, min time.Duration) *LongWaitTracker {
	return newLongWaitTracker(want, min)
}

func (*LongWaitScanner) Scan(t *LongWaitTracker, _ map[uint64][]int) map[uint64]LongWaitScan {
	return t.pass(nil)
}

func (*LongWaitScanner) Close() error { return nil }
