//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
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
	// Every class, the one that is off by default too: each has programs to load.
	rec, err := node.Start(node.Options{Watch: bpf.NodeOptions{Core: true, Failures: true, Syscalls: true, Disk: true, Startup: true, Interference: true, Credentials: true}})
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
	time.Sleep(300 * time.Millisecond) // what follows a start is attached at the container's making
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

	// An hour on, everything planted is older than the ring keeps, by the wall
	// clock (#239).
	if setsClock {
		if err := stepClock(time.Hour); err != nil {
			return row, fmt.Errorf("setting the clock: %w", err)
		}
		defer stepClock(-time.Hour)
		fmt.Fprintf(os.Stderr, "kernelmatrix: %s: the clock was set on by an hour before the dump\n", nodeRow)
	}

	missing := map[string]bool{"old exec": true, "dropped exec": true, "connect": true, "accept": true, "cred": true,
		"exit": true, "signal": true, "refused": true, "start": true, "dns " + nodeDNSNames[0]: true, "dns " + nodeDNSNames[1]: true}
	if strings.Contains(p.Detail, "no DNS failure is seen") {
		for _, name := range nodeDNSNames { // the row says so
			delete(missing, "dns "+name)
		}
	}
	if strings.Contains(p.Detail, "no container's start is followed") {
		delete(missing, "start")
	}
	var all []pb.NodeEventKind
	for k := pb.NodeEventKind_NODE_EVENT_KIND_EXEC; k <= pb.NodeEventKind_NODE_EVENT_KIND_SOCK_ERROR; k++ {
		all = append(all, k)
	}
	all = append(all, pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE)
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
		case pb.NodeEventKind_NODE_EVENT_KIND_DNS_FAILURE:
			if d := e.GetDnsFailure(); d.Outcome == "servfail" && d.Resolver == nodeResolver {
				delete(missing, "dns "+d.Name)
			}
		}
		return nil
	})
	if err != nil {
		return row, err
	}
	for deadline := time.Now().Add(5 * time.Second); missing["start"] && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if res, docs := rec.ReadStartups(&pb.ReadStartupsRequest{}); len(docs) == 1 && res.Starts[0].Owner.ContainerId == cid && docs[0].Exit != nil && docs[0].Threads > 1 {
			delete(missing, "start")
		}
	}
	// Any cgroup's: a machine that has run anything has had something wait for a CPU.
	res := rec.ReadInterference(&pb.ReadInterferenceRequest{Top: 200})
	missing["a wait for a CPU"], missing["a softirq"] = true, true
	for _, h := range res.Held {
		if h.RunQueue != nil {
			delete(missing, "a wait for a CPU")
		}
		if len(h.Softirqs) > 0 {
			delete(missing, "a softirq")
		}
	}
	if why := res.ReclaimNotTold; why != "" {
		missing["the reclaims: "+why] = true
	}
	if why := res.DiskNotTold; why != "" {
		missing["the disks: "+why] = true
	}
	missing["a request for a role's credentials"], missing["a credential file"] = true, true
	for _, a := range rec.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{}).Accesses {
		if a.Owner.ContainerId == cid && a.IdentityName == nodeRole && a.Count == 2 { // a write, and a writev
			delete(missing, "a request for a role's credentials")
		}
		if a.Owner.ContainerId == cid && a.Place == nodeKeys {
			delete(missing, "a credential file")
		}
	}
	for what, untold := range map[string]string{"a request for a role's credentials": "no request to a metadata address is seen", "a credential file": "no open of a credential file is seen"} {
		if strings.Contains(p.Detail, untold) || strings.Contains(p.Detail, "no fetch of a cloud identity's credentials is seen") {
			delete(missing, what) // the row says so
		}
	}
	row.Event = kernelmatrix.EventSeen
	if len(missing) > 0 {
		row.Event = kernelmatrix.EventMissed
		fmt.Fprintf(os.Stderr, "kernelmatrix: %s: not in the container's dump: %v\n", nodeRow, missing)
	}
	return row, nil
}

const (
	nodeDropped  = "node-dropped"
	nodeResolver = "127.0.0.99"
	nodeMetadata = "169.254.169.254:80"
	nodeRole     = "matrix-role"
	nodeKeys     = "/.aws/credentials"
)

// nodeDNSNames are asked for with write and with sendmsg: the kernel holds the
// buffers of the two in different shapes, which moved between versions (#237).
var nodeDNSNames = [2]string{"write.nodeplant.test", "sendmsg.nodeplant.test"}

// plantDNS asks a resolver of its own, that answers SERVFAIL.
func plantDNS() error {
	at := &net.UDPAddr{IP: net.ParseIP(nodeResolver), Port: 53}
	srv, err := net.ListenUDP("udp4", at)
	if err != nil {
		return err
	}
	defer srv.Close()
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := srv.ReadFromUDP(b)
			if err != nil {
				return
			}
			b[2], b[3] = 0x81, 0x82
			_, _ = srv.WriteToUDP(b[:n], from)
		}
	}()
	for i, name := range nodeDNSNames {
		q := []byte{0x50, byte(i), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		for _, l := range strings.Split(name, ".") {
			q = append(append(q, byte(len(l))), l...)
		}
		q = append(q, 0, 0, 1, 0, 1)
		r := make([]byte, 512)
		if i == 0 {
			c, err := net.DialUDP("udp4", nil, at)
			if err != nil {
				return err
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err = c.Write(q); err == nil {
				_, err = c.Read(r)
			}
			if err != nil {
				return fmt.Errorf("the resolver: %w", err)
			}
			continue
		}
		c, err := net.ListenUDP("udp4", nil)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, _, err = c.WriteMsgUDP(q, nil, at); err == nil {
			_, _, _, _, err = c.ReadMsgUDP(r, nil)
		}
		if err != nil {
			return fmt.Errorf("the resolver: %w", err)
		}
	}
	return nil
}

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
	if err := errors.Join(plantDNS(), plantCredentials()); err != nil {
		return err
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

// plantCredentials reads a file of keys, and asks a metadata server of its own for a role's, in a
// network namespace that ends with the thread.
func plantCredentials() error {
	keys := filepath.Join(os.TempDir(), "node-keys"+nodeKeys)
	defer os.RemoveAll(filepath.Dir(filepath.Dir(keys)))
	if err := errors.Join(os.MkdirAll(filepath.Dir(keys), 0o755), os.WriteFile(keys, nil, 0o600)); err != nil {
		return err
	}
	if _, err := os.ReadFile(keys); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // and never unlocked
		done <- askMetadata()
	}()
	return <-done
}

func askMetadata() error {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("a network namespace: %w", err)
	}
	at := netip.MustParseAddrPort(nodeMetadata)
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)
	lo, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := lo.SetInet4Addr(at.Addr().AsSlice()); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCSIFADDR, lo); err != nil {
		return fmt.Errorf("the address: %w", err)
	}
	lo.SetUint16(unix.IFF_UP)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, lo); err != nil {
		return fmt.Errorf("lo up: %w", err)
	}
	to := &unix.SockaddrInet4{Port: int(at.Port()), Addr: at.Addr().As4()}
	c, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(c)
	if err := errors.Join(unix.Bind(s, to), unix.Listen(s, 1), unix.Connect(c, to)); err != nil {
		return fmt.Errorf("the metadata server: %w", err)
	}
	line, rest := []byte("GET /latest/meta-data/iam/security-credentials/"+nodeRole+" HTTP/1.1\r\n"), []byte("Host: x\r\n\r\n")
	if _, err := unix.Write(c, append(slices.Clone(line), rest...)); err != nil {
		return err
	}
	_, err = unix.Writev(c, [][]byte{line, rest})
	return err
}

// stepClock adds to the machine's clock, in whole seconds.
func stepClock(by time.Duration) error {
	_, err := unix.Adjtimex(&unix.Timex{Modes: unix.ADJ_SETOFFSET, Time: unix.Timeval{Sec: int64(by / time.Second)}})
	return err
}
