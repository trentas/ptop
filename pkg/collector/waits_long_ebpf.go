//go:build linux && ebpf

package collector

import (
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// LongWaitScanner reads the processes of trackers. One goroutine at a time.
type LongWaitScanner struct {
	src   *bpf.WaitsScanner
	table []string
	clock jiffyClock
}

// OpenLongWaitScanner loads the iterators. A kernel before 6.1 is refused with
// ErrLongWaitKernel.
func OpenLongWaitScanner() (*LongWaitScanner, error) {
	src, err := bpf.OpenWaitsScanner()
	if err != nil {
		return nil, err
	}
	return &LongWaitScanner{src: src, table: longWaitTable()}, nil
}

// Track begins following waits of some kinds, that last min or more.
func (s *LongWaitScanner) Track(want LongWaitKind, min time.Duration) *LongWaitTracker {
	return newLongWaitTracker(want, min)
}

// Scan reads the processes of each cgroup, once.
func (s *LongWaitScanner) Scan(t *LongWaitTracker, cgroups map[uint64][]int) map[uint64]LongWaitScan {
	groups := make(map[uint64][]longProc, len(cgroups))
	var opened []*waitsMemory
	defer func() {
		for _, m := range opened {
			m.close()
		}
	}()
	for id, pids := range cgroups {
		groups[id] = make([]longProc, 0, len(pids))
		for _, pid := range pids {
			p := longProc{pid: pid, before: time.Now()}
			var err error
			p.tasks, p.socks, err = s.src.Read(pid, t.want&LongWaitSocket != 0)
			p.after = time.Now()
			if p.failed = err != nil || len(p.tasks) == 0; !p.failed {
				p.jiffyNs = s.clock.observe(p.tasks[0].Jiffies, p.after)
			}
			p.env = s.env(pid, func(m *waitsMemory) { opened = append(opened, m) })
			groups[id] = append(groups[id], p)
		}
	}
	return t.pass(groups)
}

// env reads a process's memory only once one of its threads has a stack to
// read.
func (s *LongWaitScanner) env(pid int, opened func(*waitsMemory)) waitsEnv {
	m := &waitsMemory{pid: pid, libcOnly: true}
	return waitsEnv{
		table: s.table,
		stack: func(t bpf.WaitsTask) []WaitFrame {
			if m.stacks == nil {
				m.open(pid)
				opened(m)
			}
			return m.stack(t)
		},
		fd: m.fd,
	}
}

func (s *LongWaitScanner) Close() error { return s.src.Close() }
