package node

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// What holds up a workload's threads beside the queue for a CPU, and what the machine itself
// was short of (#238). It is part of ReadInterference, and its rows are the same ones.

// stallTracer is *bpf.NodeStallTracer.
type stallTracer interface {
	Softirq(on bool) error
	Next() (map[uint64]*bpf.NodeStall, error)
	Open() ([]bpf.NodeStallOpen, error)
	Totals() (bpf.NodeStallCPU, error)
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

// stallsUntold is why a part of it is not seen. "": it is.
type stallsUntold struct{ global, memcg, kswapd, softirq string }

func openStallTracer() (stallTracer, stallsUntold, error) {
	t, err := bpf.OpenNodeStallTracer()
	if err != nil { // not a nil pointer in an interface
		return nil, stallsUntold{}, err
	}
	return t, stallsUntold{t.NoGlobal, t.NoMemcg, t.NoKswapd, t.NoSoftirq}, nil
}

// userHz is what /proc/stat counts in, on every architecture ptop is built for.
const userHz = 100

// readSteal is the time the hypervisor took from each CPU since the boot, by /proc/stat. nil:
// it cannot be read.
func readSteal(proc string) map[int]time.Duration {
	b, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return nil
	}
	out := map[int]time.Duration{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") || f[0] == "cpu" {
			continue
		}
		cpu, err1 := strconv.Atoi(f[0][len("cpu"):])
		n, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			return nil
		}
		out[cpu] = time.Duration(n) * time.Second / userHz
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// stolen is what each CPU lost between two readings. A CPU that came or went is not told, and
// neither is a count that went back, which some hypervisors' do.
func stolen(was, is map[int]time.Duration) map[int]time.Duration {
	if was == nil || is == nil {
		return nil
	}
	out := map[int]time.Duration{}
	for cpu, d := range is {
		if before, ok := was[cpu]; ok && d >= before {
			out[cpu] = d - before
		}
	}
	return out
}

// readPressure is the kernel's own account of the time lost for want of a resource, from the
// files that name gives. nil: it keeps none.
func readPressure(name func(resource string) string) *pb.CgroupPressure {
	one := func(resource string) *pb.Pressure {
		b, err := os.ReadFile(name(resource))
		if err != nil {
			return nil
		}
		return parsePressure(string(b))
	}
	p := &pb.CgroupPressure{Cpu: one("cpu"), Memory: one("memory"), Io: one("io")}
	if p.Cpu == nil && p.Memory == nil && p.Io == nil {
		return nil
	}
	return p
}

func cgroupPressure(dir string) *pb.CgroupPressure {
	return readPressure(func(r string) string { return filepath.Join(dir, r+".pressure") })
}

func machinePressure(proc string) *pb.CgroupPressure {
	return readPressure(func(r string) string { return filepath.Join(proc, "pressure", r) })
}

func parsePressure(text string) *pb.Pressure {
	out := &pb.Pressure{}
	for l := range strings.Lines(text) {
		f := strings.Fields(l)
		if len(f) != 5 {
			continue
		}
		s := &pb.PressureStall{}
		var errs [4]error
		s.Avg10, errs[0] = strconv.ParseFloat(strings.TrimPrefix(f[1], "avg10="), 64)
		s.Avg60, errs[1] = strconv.ParseFloat(strings.TrimPrefix(f[2], "avg60="), 64)
		s.Avg300, errs[2] = strconv.ParseFloat(strings.TrimPrefix(f[3], "avg300="), 64)
		s.TotalUsec, errs[3] = strconv.ParseUint(strings.TrimPrefix(f[4], "total="), 10, 64)
		if errs != [4]error{} {
			return nil
		}
		switch f[0] {
		case "some":
			out.Some = s
		case "full":
			out.Full = s
		}
	}
	if out.Some == nil {
		return nil
	}
	return out
}

// strain is what the machine lost over the intervals of a window.
type strain struct {
	steal  map[int]time.Duration
	read   bool // steal was
	cpus   bpf.NodeStallCPU
	kswapd bool
}

func (m *strain) add(at *runqInterval) {
	m.read = m.read || at.steal != nil
	for cpu, d := range at.steal {
		m.steal[cpu] += d
	}
	m.cpus.Add(at.cpus)
	m.kswapd = m.kswapd || at.kswapd
}

func (m *strain) wire() *pb.NodeStrain {
	out := &pb.NodeStrain{Pressure: machinePressure("/proc"),
		SoftirqsIdle: softirqsWire(&m.cpus.IdleNs), SoftirqsThread: softirqsWire(&m.cpus.ThreadNs)}
	if m.kswapd {
		out.KswapdWakes = proto.Uint64(m.cpus.KswapdWakes)
	}
	if !m.read {
		return out
	}
	all := time.Duration(0)
	for cpu, d := range m.steal {
		if all += d; d > 0 {
			out.Steal = append(out.Steal, &pb.NodeCPUSteal{Cpu: uint32(cpu), Ns: uint64(d)})
		}
	}
	slices.SortFunc(out.Steal, func(a, b *pb.NodeCPUSteal) int { return cmp.Or(cmp.Compare(b.Ns, a.Ns), cmp.Compare(a.Cpu, b.Cpu)) })
	out.StealNs = proto.Uint64(uint64(all))
	return out
}

func softirqsWire(ns *[bpf.NodeSoftirqs]uint64) (out []*pb.NodeSoftirq) {
	for i, n := range ns {
		if n > 0 {
			out = append(out, &pb.NodeSoftirq{Vector: bpf.NodeSoftirqNames[i], Ns: n})
		}
	}
	return out
}

// reclaimWire is a row's reclaims, with those its threads are in now. nil: none.
func reclaimWire(s *bpf.NodeStall, open []bpf.NodeStallOpen) *pb.NodeReclaim {
	of := func(r bpf.NodeReclaim, memcg bool) *pb.NodeReclaimStalls {
		w := &pb.NodeReclaimStalls{Stalls: r.Count, Ns: r.Ns}
		for _, o := range open {
			if o.Memcg == memcg {
				w.Open++
				w.OpenNs += uint64(o.For)
			}
		}
		if w.Stalls == 0 && w.Open == 0 {
			return nil
		}
		return w
	}
	out := &pb.NodeReclaim{Global: of(s.Global, false), Memcg: of(s.Memcg, true)}
	if out.Global == nil && out.Memcg == nil {
		return nil
	}
	return out
}
