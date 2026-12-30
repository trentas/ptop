//go:build linux && ebpf

package main

import (
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// spinning reports whether this process burns half a core with nothing to do: a
// reader that loops on a closed tracer, or a server a case left behind. Either
// also spoils what the cases after it read of ptop's own cost. A garbage
// collection is over by the second look.
func spinning() bool {
	for _, d := range []time.Duration{50 * time.Millisecond, 200 * time.Millisecond, 200 * time.Millisecond} {
		from, at := ownCPU(), time.Now()
		time.Sleep(d)
		if ownCPU()-from < time.Since(at)/2 {
			return false
		}
	}
	return true
}

func ownCPU() time.Duration {
	var u unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// checkStopped stops the network collector while records keep coming, so that
// its reader is between two of them at many of the stops. The reader has to end:
// it once took the closed tracer for a bad record, and read on for ever.
func checkStopped(g *grader, pid int) {
	const axis, rounds = "stopped", 20
	port, release, err := closedPort()
	if err != nil {
		g.broken(axis, "a port nobody listens on", err)
		return
	}
	defer release()
	stop, done := make(chan struct{}), make(chan struct{})
	quiet := sync.OnceFunc(func() { close(stop); <-done })
	defer quiet()
	go func() {
		defer close(done)
		for refused := fmt.Sprintf("127.0.0.1:%d", port); ; {
			select {
			case <-stop:
				return
			default:
				if c, err := net.Dial("tcp4", refused); err == nil {
					c.Close()
				}
			}
		}
	}()
	seen := 0
	for range rounds {
		c := collector.NewNetworkEBPFCollector()
		if err := c.Start(pid); err != nil {
			g.broken(axis, "start the network collector", err)
			return
		}
		for end := time.After(3 * time.Second); ; {
			select {
			case v := <-c.Subscribe():
				if _, ok := v.(collector.NetError); !ok {
					continue
				}
				seen++
			case <-end:
			}
			break
		}
		c.Stop()
	}
	quiet()
	if !g.check(axis, "each time, the collector was stopped with refused connects coming in", seen == rounds, fmt.Sprint(rounds), fmt.Sprint(seen)) {
		return
	}
	burns := spinning()
	g.check(axis, "a stopped collector's reader ends: this process is idle again", !burns, "under half a core", map[bool]string{true: "more", false: "under"}[burns])
}
