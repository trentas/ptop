//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/kernelmatrix"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Node mode (#214) has no target and is no collector, so its row is its own:
// a container made after the attach, whose process does one of each thing the
// recorder watches. The event is seen when all of them are in the dump, as the
// container's.

const nodeRow = "node"

func runNodeCase(peer string, wait time.Duration) (kernelmatrix.Row, error) {
	row := kernelmatrix.Row{Collector: nodeRow, Event: kernelmatrix.EventNotRun}
	rec, err := node.Start(node.Options{})
	if err != nil {
		row.State, row.Detail = "failed", kernelmatrix.Normalize(err.Error())
		return row, nil
	}
	defer rec.Close()
	p := rec.Probe()
	row.Source, row.Detail = p.Source, kernelmatrix.Normalize(p.Detail)
	row.State = strings.ToLower(strings.TrimPrefix(p.State.String(), "PROBE_STATE_"))

	cid := strings.Repeat("0123abcd", 8)
	dir := "/sys/fs/cgroup/cri-containerd-" + cid + ".scope"
	if err := os.Mkdir(dir, 0o755); err != nil {
		return row, err
	}
	defer os.Remove(dir)
	cg, err := os.Open(dir)
	if err != nil {
		return row, err
	}
	defer cg.Close()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "-nodeplant", peer)
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Cloneflags: syscall.CLONE_NEWPID}
	if out, err := cmd.CombinedOutput(); err != nil {
		return row, fmt.Errorf("the container: %w: %s", err, out)
	}

	missing := map[string]bool{"old exec": true, "dropped exec": true, "connect": true, "accept": true, "cred": true,
		"exit": true, "signal": true, "refused": true}
	var all []pb.NodeEventKind
	for k := pb.NodeEventKind_NODE_EVENT_KIND_EXEC; k <= pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR; k++ {
		all = append(all, k)
	}
	err = rec.Dump(ctx, &pb.DumpRequest{ContainerIds: []string{cid}, Kinds: all}, func(r *pb.DumpResponse) error {
		switch e := r.GetEvent(); e.GetKind() {
		case pb.NodeEventKind_NODE_EVENT_KIND_EXEC:
			x := e.GetExec()
			if x.FileChangedAfterStart == nil || x.PidInNamespace < 2 {
				break
			}
			if changed := *x.FileChangedAfterStart; changed == strings.HasSuffix(x.Path, nodeDropped) {
				delete(missing, map[bool]string{true: "dropped exec", false: "old exec"}[changed])
			}
		case pb.NodeEventKind_NODE_EVENT_KIND_CONNECT:
			if e.GetConnection().Remote == peer {
				delete(missing, "connect")
			}
		case pb.NodeEventKind_NODE_EVENT_KIND_ACCEPT:
			delete(missing, "accept")
		case pb.NodeEventKind_NODE_EVENT_KIND_CRED_CHANGE:
			if e.GetCredChange().After.Uid == 65534 {
				delete(missing, "cred")
			}
		case pb.NodeEventKind_NODE_EVENT_KIND_EXIT:
			if e.GetExit().Status.GetStatus() == 7 {
				delete(missing, "exit")
			}
		case pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL:
			if e.GetSignal().Signal == "SIGTERM" {
				delete(missing, "signal")
			}
		case pb.NodeEventKind_NODE_EVENT_KIND_CONNECT_FAILURE:
			if e.GetConnectionFailure().Reason == "refused" {
				delete(missing, "refused")
			}
		}
		return nil
	})
	if err != nil {
		return row, err
	}
	row.Event = kernelmatrix.EventSeen
	if len(missing) > 0 {
		row.Event = kernelmatrix.EventMissed
		fmt.Fprintf(os.Stderr, "kernelmatrix: %s: not in the container's dump: %v\n", nodeRow, missing)
	}
	return row, nil
}

const nodeDropped = "node-dropped"

// runNodePlant is the container's first process.
func runNodePlant(peer string) error {
	t, err := exec.LookPath("true")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(t)
	if err != nil {
		return err
	}
	time.Sleep(20 * time.Millisecond) // an inode's clock ticks
	dropped := filepath.Join(os.TempDir(), nodeDropped)
	defer os.Remove(dropped)
	if err := os.WriteFile(dropped, b, 0o755); err != nil {
		return err
	}
	nobody := exec.Command(t)
	nobody.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	for _, c := range []*exec.Cmd{exec.Command(t), exec.Command(dropped), nobody} {
		if err := c.Run(); err != nil {
			return fmt.Errorf("%s: %w", c.Path, err)
		}
	}
	for _, sh := range []string{"exit 7", "kill -TERM $$"} {
		if err := exec.Command("sh", "-c", sh).Run(); err == nil {
			return fmt.Errorf("sh -c %q succeeded", sh)
		}
	}
	if c, err := net.Dial("tcp4", "127.0.0.1:1"); err == nil {
		_ = c.Close()
		return errors.New("something listens on 127.0.0.1:1")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	for _, addr := range []string{peer, ln.Addr().String()} {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			return errors.Join(errors.New(addr), err)
		}
		_ = c.Close()
	}
	return nil
}
