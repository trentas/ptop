package node

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// sinceBoot is the clock the kernel stamps a record with. It runs through a
// suspend, and nobody sets it.
func sinceBoot() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

// waitRead waits until a file has something to read, for so long at most. A
// negative number is no file.
func waitRead(most time.Duration, fds ...int) {
	var ps []unix.PollFd
	for _, fd := range fds {
		ps = append(ps, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	_, _ = unix.Poll(ps, int(most.Milliseconds())+1)
}

// sinceBootRaw is CLOCK_MONOTONIC_RAW: the hardware's own pace, as the kernel's
// log has, where NTP hurries and slows sinceBoot. It stops in a suspend.
func sinceBootRaw() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}

// measureBoot is when the machine booted, on the wall clock as it reads now. It
// is worked out from two clocks, and what happens between the two reads is its
// error, so the closest pair of a few is kept. The error is never forwards: an
// event would then be stamped after a dump that was asked for after it, and be
// left out.
func measureBoot() (boot time.Time, off time.Duration) {
	off = -1
	for range 4 {
		before := time.Now()
		since := sinceBoot()
		if since == 0 {
			return time.Time{}, 0
		}
		if took := time.Since(before); off < 0 || took < off {
			off, boot = took, before.Round(0).Add(-since)
		}
	}
	return boot, off
}

// watchClock calls stepped each time the wall clock is set, or the machine
// comes back from a suspend, until stop is closed. The kernel cancels a timer
// that was asked to be, so nothing is read meanwhile.
func watchClock(stop <-chan struct{}, stepped func()) error {
	fd, err := unix.TimerfdCreate(unix.CLOCK_REALTIME, unix.TFD_NONBLOCK|unix.TFD_CLOEXEC)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "timerfd")
	never := unix.ItimerSpec{Value: unix.Timespec{Sec: 1 << 33}} // the year 2242
	if err := unix.TimerfdSettime(fd, unix.TFD_TIMER_ABSTIME|unix.TFD_TIMER_CANCEL_ON_SET, &never, nil); err != nil {
		_ = f.Close()
		return err
	}
	stepped() // one between the first measurement and now
	go func() {
		<-stop
		_ = f.Close()
	}()
	go func() {
		b := make([]byte, 8)
		for {
			switch _, err := f.Read(b); {
			case errors.Is(err, unix.ECANCELED):
				stepped()
			case err != nil:
				return
			}
		}
	}()
	return nil
}
