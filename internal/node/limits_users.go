package node

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The ceilings that users have (#231): inotify's. The kernel counts by user of a user
// namespace, and every workload that runs as root in the machine's shares one count.

// inotifyReader is the kernel's side: *bpf.InotifyReader.
type inotifyReader interface {
	Read() ([]bpf.InotifyHeld, error)
	Close() error
}

func openInotify() (inotifyReader, error) {
	r, err := bpf.OpenInotifyReader()
	if err != nil { // not a nil *InotifyReader in an interface
		return nil, err
	}
	return r, nil
}

// initUserNamespace is the machine's first user namespace (PROC_USER_INIT_INO).
const initUserNamespace = 0xEFFFFFFD

type userAt struct{ namespace, uid uint32 }

type userHolds struct {
	level              bpf.InotifyLevel
	binds              bool // one of the workloads asked for
	instances, watches tallyBy
}

// users reads the instances and the watches of each user that has an instance.
func (l *limitReader) users(of []pb.NodeLimitResource, w *wanted) map[pb.NodeLimitResource]*limitReading {
	out := readingsOf(of)
	every := func(format string, args ...any) {
		for _, into := range out {
			into.gap(format, args...)
		}
	}
	var held []bpf.InotifyHeld
	var err error
	if l.inotify == nil {
		l.inotify, err = l.openInotify()
	}
	if err == nil {
		held, err = l.inotify.Read()
	}
	if err != nil {
		every("%s: the kernel's counts by user, which eBPF alone reads", errnoOf(err))
		return out
	}
	// One that a fork left in two processes is one, and the first one's.
	slices.SortFunc(held, func(a, b bpf.InotifyHeld) int {
		return cmp.Or(cmp.Compare(a.Instance, b.Instance), cmp.Compare(a.Tid, b.Tid), cmp.Compare(a.FD, b.FD))
	})
	users := map[userAt]*userHolds{}
	uncounted := 0
	for i, h := range held {
		owner := l.owners.of(h.Cgroup)
		first := i == 0 || held[i-1].Instance != h.Instance
		var watches uint64
		if first && out[inotifyWatches] != nil {
			if watches, err = l.watches(h.Tid, h.FD); err != nil {
				uncounted++
			}
		}
		if h.Deeper != 0 {
			every("some users are in over %d user namespaces, one in the other: the outer ones are not told", len(h.Levels))
		}
		for _, level := range h.Levels {
			if level.Namespace == 0 {
				break
			}
			at := userAt{level.Namespace, level.UID}
			u := users[at]
			if u == nil {
				u = &userHolds{level: level, instances: tallyBy{}, watches: tallyBy{}}
				users[at] = u
			}
			u.binds = u.binds || w.owns(owner)
			if first {
				u.instances.add(owner, 1)
				u.watches.add(owner, watches)
			}
		}
	}
	if into := out[inotifyWatches]; into != nil && uncounted > 0 {
		into.gap("the watches of %d instances could not be counted: the consumers are short of them", uncounted)
	}
	for at, u := range users {
		if !u.binds {
			continue
		}
		for _, r := range []struct {
			into        *limitReading
			level, most uint64
			setting     string
			by          tallyBy
		}{
			{out[inotifyInstances], u.level.Instances, u.level.MostInstances, "instances", u.instances},
			{out[inotifyWatches], u.level.Watches, u.level.MostWatches, "watches", u.watches},
		} {
			switch {
			case r.into == nil:
				continue
			case r.most >= math.MaxInt32: // as a user namespace begins
				r.into.unlimited++
				continue
			}
			row := &pb.NodeLimit{
				Scope: pb.NodeLimitScope_NODE_LIMIT_SCOPE_USER, Owner: machine, Uid: &at.uid, UserNamespace: at.namespace,
				Level: &r.level, Ceiling: &r.most, CeilingFrom: "user.max_inotify_" + r.setting,
			}
			if at.namespace == initUserNamespace {
				row.CeilingFrom = "fs.inotify.max_user_" + r.setting
			}
			r.by.consume(row)
			r.into.rows = append(r.into.rows, row)
		}
	}
	return out
}

// countWatches counts an instance's watches: a line each in the descriptor's fdinfo.
func (l *limitReader) countWatches(tid, fd uint32) (n uint64, err error) {
	f, err := os.Open(filepath.Join(l.proc, strconv.Itoa(int(tid)), "fdinfo", strconv.Itoa(int(fd))))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	for r := bufio.NewReaderSize(f, 64<<10); ; {
		line, err := r.ReadSlice('\n')
		if bytes.HasPrefix(line, []byte("inotify ")) {
			n++
		}
		if errors.Is(err, io.EOF) {
			return n, nil
		} else if err != nil {
			return n, err
		}
	}
}
