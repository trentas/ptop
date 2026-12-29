//go:build linux && ebpf

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodeconfig: the kubelet replaces a pod's volumes (#245) ────────────────
//
// No Kubernetes: the selftest writes the volumes as the kubelet's atomic writer
// does, under a kubelet's directory of its own. A ConfigMap is a directory on the
// disk, and a Secret and a projected volume are each a tmpfs. Beside them it
// plants the renames that are none: a volume's first payload, an emptyDir with the
// same names, a rename that fails, a container that has the kubelet's layout.

func checkNodeConfig(g *grader, _ int) {
	const axis = "nodeconfig"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "a pod that has the kubelet's layout", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeconfig-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	uid := fmt.Sprintf("%08x-0245-4c0f-9a1b-c0f160000001", os.Getpid())
	volumes := filepath.Join(dir, "kubelet", "pods", uid, "volumes")
	volume := func(plugin, name string) string { return filepath.Join(volumes, "kubernetes.io~"+plugin, name) }
	app, tls, all, empty := volume("configmap", "app"), volume("secret", "tls"), volume("projected", "all"), volume("empty-dir", "scratch")
	for _, v := range []string{app, tls, all, empty} {
		if err := os.MkdirAll(v, 0o755); err != nil {
			broken("the volumes", err)
			return
		}
	}
	for _, v := range []string{tls, all} {
		if err := unix.Mount("tmpfs", v, "tmpfs", 0, "size=1m"); err != nil {
			broken("a Secret's tmpfs", err)
			return
		}
		defer unix.Unmount(v, unix.MNT_DETACH)
	}
	logs := filepath.Join(dir, "logs")
	if err := os.MkdirAll(filepath.Join(logs, "shop_api-0_"+uid), 0o755); err != nil {
		broken("the pod's log directory", err)
		return
	}
	defer node.PodLogsForSelftest(logs)()

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Failures: true, AggInterval: failEvery}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	from := time.Now()

	type swap struct {
		volume, kind  string
		before, after time.Time
	}
	var swaps []swap
	n := 0
	last := map[string]string{}
	write := func(v, kind string) error { // a first payload when it has none
		n++
		ts := fmt.Sprintf("..2026_12_28_10_00_00.%09d", n)
		err := atomicWrite(v, ts, []string{"a.conf"}, last[v], func(rename func() error) error {
			s := swap{volume: filepath.Base(v), kind: kind, before: time.Now()}
			err := rename()
			s.after = time.Now()
			if last[v] != "" && kind != "" {
				swaps = append(swaps, s)
			}
			return err
		})
		last[v] = ts
		return err
	}
	for _, w := range []struct {
		volume, kind string
		times        int
	}{{app, "CONFIGMAP", 3}, {tls, "SECRET", 2}, {all, "PROJECTED", 2}, {empty, "", 2}} {
		for range w.times {
			if err := write(w.volume, w.kind); err != nil {
				broken("a payload of "+w.volume, err)
				return
			}
		}
	}
	// A rename the kernel refuses: the link cannot take a directory's place.
	refused := volume("configmap", "refused")
	if err := os.MkdirAll(filepath.Join(refused, "..data", "x"), 0o755); err != nil {
		broken("the rename that fails", err)
		return
	}
	if err := unix.Symlink("x", filepath.Join(refused, "..data_tmp")); err != nil {
		broken("the rename that fails", err)
		return
	}
	if err := unix.Rename(filepath.Join(refused, "..data_tmp"), filepath.Join(refused, "..data")); err == nil {
		broken("the rename that fails", fmt.Errorf("it did not"))
		return
	}
	// A container with the kubelet's layout in it.
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodeconfig-%d", os.Getpid())
	defer removeCgroups(base)
	pod := nodePod{base: base, uid: "24524524-0245-4c0f-9a1b-c0f160000002", cid: strings.Repeat("0245c0f1", 8)}
	defer pod.rmdir()
	fake := volume("configmap", "fake")
	if err := renameInPod(pod, fake); err != nil {
		broken("a container's rename", err)
		return
	}
	to := time.Now()

	_, events, err := nodeDump(rec, &pb.DumpRequest{From: timestamppb.New(from), To: timestamppb.New(to),
		Kinds: []pb.NodeEventKind{pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED}})
	if err != nil {
		broken("a dump", err)
		return
	}
	var got, want []string
	for _, e := range events {
		x := e.GetConfigReplaced()
		got = append(got, x.GetVolume()+" "+strings.TrimPrefix(x.GetKind().String(), "CONFIG_KIND_"))
	}
	for _, s := range swaps {
		want = append(want, s.volume+" "+s.kind)
	}
	same := fmt.Sprint(got) == fmt.Sprint(want)
	g.check(axis, "each replacement is told once, by volume and kind, and nothing else is", same, fmt.Sprint(want), fmt.Sprint(got))
	if same {
		ok, by := true, true
		for i, e := range events {
			at := e.Time.AsTime()
			// The kernel's clock against this process's: they are read apart.
			const slack = time.Millisecond
			ok = ok && !at.Before(swaps[i].before.Add(-slack)) && !at.After(swaps[i].after.Add(slack))
			o := e.Owner
			by = by && o.PodUid == uid && o.PodName == "api-0" && o.PodNamespace == "shop" && o.ContainerId == "" && e.Process.GetPid() == uint32(os.Getpid())
		}
		g.check(axis, "  at the time of its rename", ok, "between the clock's readings beside it", describeTimes(events, from))
		g.check(axis, "  its pod's, and done by the process that did it", by, "shop/api-0", describeOwners(events))
	}
	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(to), PodUids: []string{uid}})
	if err != nil {
		broken("a summary", err)
		return
	}
	count := "none"
	for _, w := range s.Workloads {
		for _, c := range w.Counts {
			if c.Kind == pb.NodeEventKind_NODE_EVENT_KIND_CONFIG_REPLACED && c.Count != nil {
				count = fmt.Sprint(*c.Count)
			}
		}
	}
	g.check(axis, "a summary of the pod counts them", count == fmt.Sprint(len(swaps)), fmt.Sprint(len(swaps)), count)
}

func describeTimes(events []*pb.NodeEvent, from time.Time) string {
	var out []string
	for _, e := range events {
		out = append(out, e.Time.AsTime().Sub(from).Round(time.Microsecond).String())
	}
	return strings.Join(out, " ")
}

// renameInPod has a process of a pod replace a payload at dir.
func renameInPod(p nodePod, dir string) error {
	if err := p.mkdir(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, l := range []string{"..data", "..data_tmp"} {
		if err := os.Symlink("x", filepath.Join(dir, l)); err != nil {
			return err
		}
	}
	cg, err := os.Open(p.dir())
	if err != nil {
		return err
	}
	defer cg.Close()
	cmd := exec.Command("mv", "-T", filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data"))
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("mv: %w: %s", err, out)
	}
	return nil
}
