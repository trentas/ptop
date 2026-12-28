//go:build linux && ebpf

// waitscan is what a blocked_wait trigger's look at a workload costs ptop
// (#235). bench/waitscan/run.sh starts the workloads:
//
//	sudo waitscan <name> <looks> <pid>...
//
// It prints the CPU time of a look, all of the process's threads and the
// kernel's walk in it, and what ptop's memory grew by.
package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

func main() {
	looks, err := strconv.Atoi(os.Args[2])
	if err != nil {
		panic(err)
	}
	var pids []int
	for _, a := range os.Args[3:] {
		pid, err := strconv.Atoi(a)
		if err != nil {
			panic(err)
		}
		pids = append(pids, pid)
	}
	before := rss()
	s, err := collector.OpenLongWaitScanner()
	if err != nil {
		panic(err)
	}
	defer s.Close()
	t := s.Track(collector.LongWaitAny, 2*time.Second)
	look := func() collector.LongWaitScan { return s.Scan(t, map[uint64][]int{1: pids})[1] }
	look()
	time.Sleep(2100 * time.Millisecond)
	c := cpu()
	r := look() // every wait is over the minimum at once, and is told apart now
	first := cpu() - c
	var each []time.Duration
	for range looks {
		c := cpu()
		r = look()
		each = append(each, cpu()-c)
		time.Sleep(20 * time.Millisecond)
	}
	slices.Sort(each)
	fmt.Printf("%-34s %5d %7d %9.2f %9.2f %9.2f %7.1f   %v, %d undetermined\n", os.Args[1], len(pids), r.Threads,
		ms(each[len(each)/2]), ms(each[len(each)*9/10]), ms(first), float64(rss()-before)/1024, r.Kinds, r.Undetermined)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func cpu() time.Duration {
	var u unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// rss is in KiB.
func rss() int {
	b, _ := os.ReadFile("/proc/self/status")
	_, v, _ := strings.Cut(string(b), "VmRSS:")
	n, _ := strconv.Atoi(strings.Fields(v)[0])
	return n
}
