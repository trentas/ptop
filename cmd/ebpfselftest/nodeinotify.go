//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodeinotify: inotify's two ceilings, and who holds what is counted (#231) ───
//
// Three pods. One makes instances as a user of its own until the kernel says EMFILE,
// and another shares that user and has only watches to its name. The third is root in
// a user namespace with ceilings of its own, and stops at both. A child of each has
// its descriptors too, which are no more instances.

//go:embed testdata/nodeinotify.c
var nodeInotifySource []byte

func checkNodeInotify(g *grader, _ int) {
	const axis, what = "nodeinotify", "inotify instances and watches"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, what, "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	setting := func(name string) string {
		b, _ := os.ReadFile("/proc/sys/fs/inotify/" + name)
		return strings.TrimSpace(string(b))
	}
	most, mostWatches := setting("max_user_instances"), setting("max_user_watches")
	// Low enough to be reached: a desktop can have it at a million.
	if n, err := strconv.Atoi(most); err != nil || n > 20000 {
		g.skip(axis, what, "fs.inotify.max_user_instances is "+most)
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeinotify-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	err = os.Chmod(dir, 0o755)
	for i := range 64 {
		err = errors.Join(err, os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), nil, 0o644))
	}
	if err != nil {
		broken("files to watch", err)
		return
	}
	bin, err := buildC(dir, "nodeinotify", nodeInotifySource, []string{"-O1"})
	if err != nil {
		broken("building the pods' program", err)
		return
	}
	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodeinotify-%d", os.Getpid())
	defer removeCgroups(base)
	const uid, instances, watches = 231231, 5, 20 // the last two: the third pod's ceilings
	type planted struct {
		pod                  nodePod
		made, watched        int
		noInstance, noWatch  unix.Errno
		uid, instances, want int
	}
	// The second is first: there is no instance left for it after the other.
	pods := []*planted{{uid: uid, instances: 3, want: 40}, {uid: uid, want: 11}, {instances: instances, want: watches}}
	for i, p := range pods {
		p.pod = nodePod{base: base, uid: fmt.Sprintf("%08x-0231-4b10-8c4e-f0000000000%d", os.Getpid(), i), cid: strings.Repeat(fmt.Sprintf("0231cc%02d", i), 8)}
		defer p.pod.rmdir()
		if err := p.pod.mkdir(); err != nil {
			broken("the pods' cgroups", err)
			return
		}
		run, err := startIn(p.pod, bin, strconv.Itoa(p.uid), strconv.Itoa(p.instances), strconv.Itoa(p.want), dir)
		if err != nil && p.uid == 0 {
			g.skip(axis, "a user namespace with ceilings of its own", err.Error())
			pods = pods[:i]
			break
		}
		if err != nil {
			broken("a pod", err)
			return
		}
		defer run.stop()
		line, err := run.line()
		if _, err1 := fmt.Sscan(line, &p.made, &p.watched, &p.noInstance, &p.noWatch); err != nil || err1 != nil {
			broken("what a pod got", fmt.Errorf("%q: %w", line, errors.Join(err, err1)))
			return
		}
	}
	if n, _ := strconv.Atoi(most); pods[1].noInstance != unix.EMFILE || pods[0].made+pods[1].made != n {
		broken("the ceiling on instances", fmt.Errorf("%d and %d of %s, %v", pods[0].made, pods[1].made, most, pods[1].noInstance))
		return
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Core: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer rec.Close()
	read := func(res pb.NodeLimitResource, of ...string) *pb.NodeLimitReading {
		r, err := rec.ReadLimits(context.Background(), &pb.ReadLimitsRequest{Resources: []pb.NodeLimitResource{res}, Top: 100, PodUids: of})
		if err != nil {
			broken("read the limits", err)
			return &pb.NodeLimitReading{}
		}
		return r.Readings[0]
	}
	names := map[string]string{}
	for i, p := range pods {
		names[p.pod.uid] = []string{"shares", "full", "inner"}[i]
	}
	// say is a user's row, with the pods that hold what it counts.
	say := func(l *pb.NodeLimitReading, match func(*pb.NodeLimit) bool) string {
		for _, r := range l.Rows {
			if !match(r) {
				continue
			}
			s := fmt.Sprintf("%d/%d %s", r.GetLevel(), r.GetCeiling(), r.CeilingFrom)
			for _, c := range r.Consumers {
				s += fmt.Sprintf(", %s %d", names[c.Owner.PodUid], c.Count)
			}
			return s
		}
		return "no row"
	}
	inst, watch := read(pb.NodeLimitResource_NODE_LIMIT_RESOURCE_INOTIFY_INSTANCES), read(pb.NodeLimitResource_NODE_LIMIT_RESOURCE_INOTIFY_WATCHES)
	gaps := func(l *pb.NodeLimitReading) string {
		if len(l.Gaps) > 0 {
			return fmt.Sprintf(" (gaps %q)", l.Gaps)
		}
		return ""
	}
	check := func(what, want, got string, l *pb.NodeLimitReading) {
		got += gaps(l)
		g.check(axis, what, got == want, want, got)
	}
	theirs := func(r *pb.NodeLimit) bool { return r.GetUid() == uid }
	check("a user's instances, when inotify_init() says EMFILE, and the two pods that hold them",
		fmt.Sprintf("%s/%s fs.inotify.max_user_instances, full %d, shares 3", most, most, pods[1].made), say(inst, theirs), inst)
	check("  and its watches", fmt.Sprintf("51/%s fs.inotify.max_user_watches, shares 40, full 11", mostWatches), say(watch, theirs), watch)

	one := read(pb.NodeLimitResource_NODE_LIMIT_RESOURCE_INOTIFY_WATCHES, pods[0].pod.uid)
	g.check(axis, "asked for one pod, the user it runs as and no other", len(one.Rows) == 1 && theirs(one.Rows[0]), "1 row, uid 231231", fmt.Sprintf("%d rows, %s", len(one.Rows), say(one, theirs)))
	if len(pods) < 3 {
		return
	}
	p := pods[2]
	if p.noInstance != unix.EMFILE || p.noWatch != unix.ENOSPC || p.made != instances || p.watched != watches {
		broken("the user namespace's ceilings", fmt.Errorf("%d instances and %d watches, %v and %v", p.made, p.watched, p.noInstance, p.noWatch))
		return
	}
	inner := func(r *pb.NodeLimit) bool { return strings.HasPrefix(r.CeilingFrom, "user.") }
	check("a user namespace's own ceilings, when it says EMFILE", "5/5 user.max_inotify_instances, inner 5", say(inst, inner), inst)
	check("  and ENOSPC", "20/20 user.max_inotify_watches, inner 20", say(watch, inner), watch)
	// The machine's root is charged for them too, and has others.
	outer := func(l *pb.NodeLimitReading, of uint64) (ok bool, got string) {
		for _, r := range l.Rows {
			if r.Uid != nil && *r.Uid == 0 && !inner(r) {
				for _, c := range r.Consumers {
					ok = ok || c.Owner.PodUid == p.pod.uid && c.Count == of && r.GetLevel() >= of
				}
				got = say(l, func(k *pb.NodeLimit) bool { return k == r })
			}
		}
		return ok, got
	}
	ok1, got1 := outer(inst, instances)
	ok2, got2 := outer(watch, watches)
	g.check(axis, "  which the user that made the namespace is charged for too", ok1 && ok2, "inner 5, inner 20", got1+"; "+got2)
}
