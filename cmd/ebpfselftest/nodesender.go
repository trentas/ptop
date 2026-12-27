//go:build linux && ebpf

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodesender: what a signal's sender is to who got it (#353) ─────────────
//
// A pod's processes are ended by the pod's second container, by another pod, by
// the machine and by a program called runc, inside and outside the pod. Then the
// runtimes this machine has, Docker's and Podman's, end a container of theirs.

func checkNodeSender(g *grader, _ int) {
	const axis = "nodesender"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodesender-%d", os.Getpid())
	target := nodePod{base: base, uid: "353a0001-93b2-4c55-8f0e-21a6c4e0b7f3", cid: strings.Repeat("a353b001", 8)}
	sidecar := target
	sidecar.cid = strings.Repeat("a353b002", 8)
	other := nodePod{base: base, uid: "353a0003-3333-4444-8555-666677778888", cid: strings.Repeat("a353b003", 8)}
	defer removeCgroups(sidecar.dir(), target.dir(), target.slice(), other.dir(), other.slice(), base)
	for _, p := range []nodePod{target, sidecar, other} {
		if err := p.mkdir(); err != nil {
			g.skip(axis, "a signal's sender is told by its pod", "no cgroup v2 hierarchy to make pods' cgroups in")
			return
		}
	}
	bin, err := os.MkdirTemp("", "ptop-selftest-nodesender-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(bin)
	sh, err := os.ReadFile("/bin/sh")
	if err != nil {
		broken("sh(1)", err)
		return
	}
	runc := filepath.Join(bin, "runc")
	if err := os.WriteFile(runc, sh, 0o755); err != nil {
		broken("a program called runc", err)
		return
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()

	// in starts a program in a pod's container, or in the selftest's own cgroup.
	in := func(p *nodePod, name string, args ...string) (*exec.Cmd, error) {
		cmd := exec.Command(name, args...)
		if p != nil {
			cg, err := os.Open(p.dir())
			if err != nil {
				return nil, err
			}
			defer cg.Close()
			cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		}
		return cmd, cmd.Start()
	}
	// signalOf is the signal a process got since a time, as a dump has it.
	signalOf := func(from time.Time, pid int, name string) *pb.NodeSignal {
		_, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_SIGNAL}})
		if err != nil {
			broken("dump the signals", err)
			return nil
		}
		for _, e := range events {
			if s := e.GetSignal(); e.GetProcess().GetPid() == uint32(pid) && s.Signal == name {
				return s
			}
		}
		return nil
	}
	say := func(s *pb.NodeSignal) string {
		return strings.TrimPrefix(s.GetSenderClass().String(), "NODE_SENDER_CLASS_") + " by " + s.GetSenderComm()
	}
	for _, c := range []struct {
		claim, sender string
		from          *nodePod
		want          string
	}{
		{"the pod's second container is the same pod", "/bin/sh", &sidecar, "SAME_POD"},
		{"a program called runc inside the pod is no runtime", runc, &sidecar, "SAME_POD"},
		{"another pod is another workload", "/bin/sh", &other, "OTHER_WORKLOAD"},
		{"a process of the machine is the host", "/bin/sh", nil, "HOST"},
		{"runc outside any pod is the runtime", runc, nil, "RUNTIME"},
	} {
		from := time.Now()
		victim, err := in(&target, "sleep", "60")
		if err != nil {
			broken("the process that is ended", err)
			return
		}
		kill, err := in(c.from, c.sender, "-c", "kill -TERM "+strconv.Itoa(victim.Process.Pid)+"; exit 0")
		if err == nil {
			err = kill.Wait()
		}
		if err != nil {
			_ = victim.Process.Kill()
			_ = victim.Wait()
			broken("the process that ends it", err)
			return
		}
		_ = victim.Wait()
		want := c.want + " by " + filepath.Base(c.sender)
		got := say(signalOf(from, victim.Process.Pid, "SIGTERM"))
		g.check(axis, c.claim, got == want, want, got)
	}

	for _, r := range []struct{ name, parent string }{{"docker", "containerd-shim"}, {"podman", "conmon"}} {
		claim := r.name + "'s runtime is told by its own name"
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		run := func(stdin []byte, args ...string) (string, error) {
			cmd := exec.CommandContext(ctx, r.name, args...)
			cmd.Stdin = bytes.NewReader(stdin)
			var errs bytes.Buffer
			cmd.Stderr = &errs
			out, err := cmd.Output()
			if err != nil {
				err = fmt.Errorf("%s %s: %w: %s", r.name, args[0], err, errs.String())
			}
			return strings.TrimSpace(string(out)), err
		}
		func() {
			defer cancel()
			if _, err := run(nil, "info"); err != nil {
				g.skip(axis, claim, "no "+r.name+" that answers on this machine")
				return
			}
			name := fmt.Sprintf("ptop-selftest-%d", os.Getpid())
			if _, err := run(usrImage(), "import", "-", name); err != nil {
				broken("an image", err)
				return
			}
			defer run(nil, "rmi", "-f", name)
			defer run(nil, "rm", "-f", name)
			if _, err := run(nil, "run", "-d", "--name", name, "--network", "none", "-v", "/usr:/usr:ro", name, "/usr/bin/sleep", "300"); err != nil {
				broken("a container", err)
				return
			}
			out, err := run(nil, "inspect", "-f", "{{.State.Pid}}", name)
			pid, convErr := strconv.Atoi(out)
			if err != nil || convErr != nil || pid == 0 {
				broken("the container's process", fmt.Errorf("%q, %v", out, err))
				return
			}
			stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
			_, rest, _ := strings.Cut(string(stat), ") ")
			parent := ""
			if f := strings.Fields(rest); len(f) > 1 {
				b, _ := os.ReadFile("/proc/" + f[1] + "/comm")
				parent = strings.TrimSpace(string(b))
			}
			from := time.Now()
			if _, err := run(nil, "kill", name); err != nil {
				broken("end the container", err)
				return
			}
			s := signalOf(from, pid, "SIGKILL")
			g.check(axis, claim, s.GetSenderClass() == pb.NodeSenderClass_NODE_SENDER_CLASS_RUNTIME, "RUNTIME", say(s))
			g.check(axis, r.name+"'s container has the parent the table names", parent == r.parent, r.parent, parent)
		}()
	}
}

// usrImage is an image of nothing but the links into /usr that this machine's
// root has: its programs run in it, with /usr mounted.
func usrImage() []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	_ = w.WriteHeader(&tar.Header{Name: "usr/", Typeflag: tar.TypeDir, Mode: 0o755})
	for _, l := range []string{"bin", "lib", "lib64"} {
		if to, err := os.Readlink("/" + l); err == nil {
			_ = w.WriteHeader(&tar.Header{Name: l, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777})
		}
	}
	_ = w.Close()
	return b.Bytes()
}
