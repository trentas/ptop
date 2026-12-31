//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── noderesets: a reset, and the silence before it (#235) ───
//
// A pod has a connection to each of these addresses, which end as each says. The address
// is what tells them apart: an established connection's port is not kept.

const (
	nodeResetsPeer = "noderesets:"
	resetQuiet     = 1300 * time.Millisecond // over the second that is a silence
)

type resetPlant struct {
	addr, what string
	idle       string // "yes", "no", or "not known"
	// client is the pod's side, after the connect.
	client func(c *net.TCPConn) error
	server func(c *net.TCPConn)
}

func resetPlants() []resetPlant {
	send := func(c *net.TCPConn) error { _, err := c.Write([]byte("ping")); return err }
	after := func(d time.Duration) func(*net.TCPConn) error {
		return func(c *net.TCPConn) error { time.Sleep(d); return send(c) }
	}
	silent := func(*net.TCPConn) error { return nil }
	read := func(c *net.TCPConn) { _, _ = c.Read(make([]byte, 4)) }
	reset := func(c *net.TCPConn) { _ = c.SetLinger(0); _ = c.Close() }
	return []resetPlant{
		{"127.0.0.41", "in the middle of an exchange", "no", send, func(c *net.TCPConn) { read(c); reset(c) }},
		{"127.0.0.42", "out of a silence", "yes", silent, func(c *net.TCPConn) { time.Sleep(resetQuiet); reset(c) }},
		{"127.0.0.43", "out of a silence that a reply began", "yes", send, func(c *net.TCPConn) {
			read(c)
			_, _ = c.Write([]byte("pong"))
			time.Sleep(resetQuiet)
			reset(c)
		}},
		{"127.0.0.44", "to a send after a silence, by a peer that had forgotten the connection", "yes", after(resetQuiet), func(c *net.TCPConn) {
			time.Sleep(resetQuiet / 2)
			vanish(c)
		}},
		{"127.0.0.45", "to a send soon after, by a peer that had forgotten it", "no", after(100 * time.Millisecond), func(c *net.TCPConn) {
			time.Sleep(20 * time.Millisecond)
			vanish(c)
		}},
		{"127.0.0.46", "to a send that was repeated for a second and a half", "no", after(100 * time.Millisecond), func(c *net.TCPConn) {
			deaf(c)
			time.Sleep(1200 * time.Millisecond)
			vanish(c)
		}},
		{"127.0.0.47", "to a send after a silence, which was acknowledged first", "not known", after(resetQuiet), func(c *net.TCPConn) {
			withFD(c, func(fd int) error { return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_QUICKACK, 1) })
			read(c)
			time.Sleep(30 * time.Millisecond)
			reset(c)
		}},
		{"127.0.0.48", "to one of the sends of a stream that nothing answers, by a peer that had forgotten it", "no", func(c *net.TCPConn) error {
			for range 5 {
				if err := send(c); err != nil {
					return err
				}
				time.Sleep(300 * time.Millisecond)
			}
			return send(c)
		}, func(c *net.TCPConn) {
			_, _ = io.ReadFull(c, make([]byte, 20))
			time.Sleep(50 * time.Millisecond)
			vanish(c)
		}},
	}
}

func withFD(c *net.TCPConn, f func(fd int) error) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return errors.Join(raw.Control(func(fd uintptr) { err = f(int(fd)) }), err)
}

// vanish takes the socket away and tells the other end nothing: what it sends next has no
// socket to go to.
func vanish(c *net.TCPConn) {
	if err := withFD(c, func(fd int) error { return unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_REPAIR, 1) }); err != nil {
		fmt.Fprintln(os.Stderr, "noderesets: TCP_REPAIR:", err)
	}
	_ = c.Close()
}

// deaf has the kernel drop what comes to the socket, before TCP sees it.
func deaf(c *net.TCPConn) {
	err := withFD(c, func(fd int) error {
		f := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K} // 0 bytes of each packet
		return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &f})
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "noderesets: SO_ATTACH_FILTER:", err)
	}
}

// runNodeResets is the pod: a connection to each address, at once, until it is reset.
func runNodeResets(port string) {
	fmt.Println("ready")
	_, _ = fmt.Scanln()
	var wait sync.WaitGroup
	errs := make([]error, len(resetPlants()))
	for i, p := range resetPlants() {
		wait.Go(func() {
			c, err := net.DialTimeout("tcp4", net.JoinHostPort(p.addr, port), 5*time.Second)
			if err == nil {
				defer c.Close()
				if err = p.client(c.(*net.TCPConn)); err == nil {
					_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
					for err == nil {
						_, err = c.Read(make([]byte, 16))
					}
				}
			}
			if !errors.Is(err, unix.ECONNRESET) {
				errs[i] = fmt.Errorf("%s: %v, and not a reset", p.addr, err)
			}
		})
	}
	wait.Wait()
	if err := errors.Join(errs...); err != nil {
		fmt.Println("error:", strings.ReplaceAll(err.Error(), "\n", "; "))
		return
	}
	fmt.Println("done")
	_, _ = fmt.Scanln()
}

func checkNodeResets(g *grader, _ int) {
	const axis = "noderesets"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "a reset, and the silence before it", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-noderesets-%d", os.Getpid())
	defer removeCgroups(base)
	pod := nodePod{base: base, uid: fmt.Sprintf("%08x-0235-4b10-8c4e-e00000000001", os.Getpid()), cid: strings.Repeat("0235ab01", 8)}
	if err := pod.mkdir(); err != nil {
		broken("the pod's cgroup", err)
		return
	}
	defer pod.rmdir()

	port := 0
	for _, p := range resetPlants() {
		l, err := net.Listen("tcp4", net.JoinHostPort(p.addr, strconv.Itoa(port)))
		if err != nil {
			broken("a peer", err)
			return
		}
		defer l.Close()
		port = l.Addr().(*net.TCPAddr).Port
		go func() {
			if c, err := l.Accept(); err == nil {
				p.server(c.(*net.TCPConn))
			}
		}()
	}
	run, err := pod.startPeer(nodeResetsPeer + strconv.Itoa(port))
	if err != nil {
		broken("the pod", err)
		return
	}
	defer run.stop()
	if _, err := run.line(); err != nil {
		broken("the pod", err)
		return
	}
	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	armed := map[uint64]string{}
	for _, phase := range []pb.NodeResetPhase{pb.NodeResetPhase_NODE_RESET_PHASE_AFTER_IDLE, pb.NodeResetPhase_NODE_RESET_PHASE_ESTABLISHED} {
		id, err := rec.Arm(&pb.ArmRequest{Trigger: &pb.NodeTrigger{
			Kind: pb.NodeTriggerKind_NODE_TRIGGER_KIND_RESET_RECEIVED, ResetPhase: phase, Scope: &pb.NodeTrigger_PodUid{PodUid: pod.uid},
			TtlSeconds: 60, MaxFires: 100, CooldownSeconds: proto.Uint32(0), PostSeconds: proto.Uint32(0),
		}})
		if err != nil {
			broken("arm "+phase.String(), err)
			return
		}
		armed[id] = strings.ToLower(strings.TrimPrefix(phase.String(), "NODE_RESET_PHASE_"))
	}
	_, err = fmt.Fprintln(run.in, "go")
	said, err1 := run.line()
	if err = errors.Join(err, err1); err != nil || said != "done" {
		broken("the pod's connections", fmt.Errorf("%q: %w", said, err))
		return
	}

	_, events, err := nodeDump(rec, &pb.DumpRequest{PodUids: []string{pod.uid}, Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_RESET}})
	if err != nil {
		broken("the dump", err)
		return
	}
	idle := func(f *pb.NodeConnectionFailure) string {
		switch {
		case f.AfterIdle == nil:
			return "not known"
		case *f.AfterIdle:
			return "yes"
		}
		return "no"
	}
	for _, p := range resetPlants() {
		var got []string
		for _, e := range events {
			if f := e.GetConnectionFailure(); f.Remote == p.addr+":0" {
				got = append(got, fmt.Sprintf("%d: %s", e.Counted.Count, idle(f)))
			}
		}
		want := "[1: " + p.idle + "]"
		g.check(axis, "a reset "+p.what+": after a silence, "+p.idle, fmt.Sprint(got) == want, want, fmt.Sprint(got))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fired, wrong := map[string]int{}, 0
	_ = rec.WatchFires(ctx, 0, func(f *pb.NodeTriggerFire) error {
		if f.Ready {
			return nil
		}
		phase := armed[f.TriggerId]
		if fired[phase]++; phase == "after_idle" && idle(f.Event.GetConnectionFailure()) != "yes" {
			wrong++
		}
		if len(fired) == len(armed) && fired["established"] > 1 {
			cancel()
		}
		return nil
	})
	g.check(axis, "a trigger on after_idle fires for one, and never for another; one on established for any", fired["after_idle"] > 0 && fired["established"] > 0 && wrong == 0,
		"both, 0 wrong", fmt.Sprintf("%v, %d wrong", fired, wrong))
}
