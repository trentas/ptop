//go:build !linux

package node

import (
	"errors"
	"time"
)

// Node mode needs eBPF, and these have no reader without it.

func sinceBoot() time.Duration { return 0 }

func waitRead(most time.Duration, _ ...int) { time.Sleep(most) }

func sinceBootRaw() time.Duration { return 0 }

func measureBoot() (time.Time, time.Duration) { return time.Time{}, 0 }

func watchClock(<-chan struct{}, func()) error { return errors.New("node mode runs on Linux") }
