//go:build linux

// listcap is what longer lists cost a stream (#393): ptop's own CPU and memory, and
// the bytes of each list's reading, by --list-cap.
//
//	sudo listcap <ptop> <target program> <seconds a round> <cap>...
//
// Each cap is a round: a ptop of its own on the one target, with one subscriber. The
// first three seconds, where the probes attach and most names are resolved, are not
// in its figures, but for the CPU time they took.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const settle = 3 * time.Second

func main() {
	seconds, err := strconv.Atoi(os.Args[3])
	check(err)
	target := exec.Command(os.Args[2])
	check(target.Start())
	defer func() { _ = target.Process.Kill(); _ = target.Wait() }()
	fmt.Printf("%4s %10s %10s %8s %8s   %s\n", "cap", "start ms", "% of core", "RSS MiB", "KB/s", "bytes a reading, listed of all: cpu, heap, off-cpu, locks")
	for _, a := range os.Args[4:] {
		round(os.Args[1], target.Process.Pid, a, time.Duration(seconds)*time.Second)
	}
}

type list struct{ n, bytes, listed, of int }

func round(ptop string, pid int, listCap string, window time.Duration) {
	dir, err := os.MkdirTemp("", "listcap-")
	check(err)
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	cmd := exec.Command(ptop, "--pid", strconv.Itoa(pid), "--serve", "unix://"+sock, "--list-cap", listCap)
	check(cmd.Start())
	defer func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() }()
	for range 200 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	check(err)
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), settle+window)
	defer cancel()
	stream, err := pb.NewEventStreamServiceClient(conn).Subscribe(ctx, &pb.SubscribeRequest{})
	check(err)

	var lists [4]list
	var total int
	var before time.Duration
	begun := time.Now()
	started := false
	for {
		m, err := stream.Recv()
		if ctx.Err() != nil {
			break
		}
		check(err)
		if !started {
			if time.Since(begun) < settle {
				continue
			}
			started, before = true, cpu(cmd.Process.Pid)
		}
		n := proto.Size(m)
		total += n
		add := func(i, listed int, of uint32) {
			l := &lists[i]
			l.n, l.bytes, l.listed, l.of = l.n+1, l.bytes+n, l.listed+listed, l.of+int(of)
		}
		switch ev := m.GetEvent(); {
		case ev.GetCpuProfile() != nil:
			add(0, len(ev.GetCpuProfile().GetSites()), ev.GetCpuProfile().GetTotalSites())
		case ev.GetHeap() != nil:
			add(1, len(ev.GetHeap().GetTopCallSites()), ev.GetHeap().GetTotalCallSites())
		case ev.GetOffCpu() != nil:
			add(2, len(ev.GetOffCpu().GetSites()), ev.GetOffCpu().GetTotalSites())
		case ev.GetLocks() != nil:
			add(3, len(ev.GetLocks().GetLocks()), ev.GetLocks().GetTotalLocks())
		}
	}
	used := cpu(cmd.Process.Pid) - before
	fmt.Printf("%4s %10d %10.1f %8d %8.1f  ", listCap, before.Milliseconds(), 100*used.Seconds()/window.Seconds(), rss(cmd.Process.Pid)>>20, float64(total)/window.Seconds()/1e3)
	for _, l := range lists {
		if l.n == 0 {
			fmt.Print("  none")
			continue
		}
		fmt.Printf("  %d (%d of %d)", l.bytes/l.n, l.listed/l.n, l.of/l.n)
	}
	fmt.Println()
}

// cpu is the process's own time, user and system, from /proc/<pid>/stat.
func cpu(pid int) time.Duration {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	check(err)
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	u, err := strconv.Atoi(f[11])
	check(err)
	s, err := strconv.Atoi(f[12])
	check(err)
	return time.Duration(u+s) * 10 * time.Millisecond
}

func rss(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	check(err)
	n, err := strconv.Atoi(strings.Fields(string(b))[1])
	check(err)
	return n * os.Getpagesize()
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "listcap:", err)
		os.Exit(1)
	}
}
