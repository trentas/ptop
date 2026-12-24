package node

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

const (
	// recordPrice is what ptop spends on a record, in ns, until it has read
	// pricedRecords between two readings and knows (bench/nodeload).
	recordPrice   = 2500
	pricedRecords = 1000
)

// govern measures what node mode costs, and sheds what the budget does not
// cover (#220).
func (r *Recorder) govern() {
	units := []shedUnit{}
	hard := 0
	for _, u := range shedOrder {
		if !r.src.Attached(u.hook) { // a gap, and costs nothing
			continue
		}
		units = append(units, u)
		if u.hook != shedOrder[len(shedOrder)-1].hook {
			hard = len(units)
		}
	}
	b := r.opts.Budget
	g := newGovernor(b, len(units), hard, time.Now())
	t := time.NewTicker(b.Every)
	defer t.Stop()
	maps := r.src.MapBytes() // allocated whole at the load
	price := float64(recordPrice)
	prev := r.spent()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
		}
		now := r.spent()
		dt := now.at.Sub(prev.at)
		skip := now.failed || prev.failed || dt <= 0
		u := usage{
			programs: 100 * (now.programs - prev.programs) / float64(dt),
			ptop:     100 * float64(now.ptop-prev.ptop) / float64(dt),
			memory:   now.rss + maps, known: true,
		}
		r.fitMemory(u.memory)
		if skip {
			prev = now
			continue
		}
		// A dump costs what the client asked for, and is no reason to stop
		// recording. Its CPU cannot be told from the recording's, which a
		// reading with no dump in it priced: so many ns a record. A client that
		// never stops asking then neither has anything shed, nor keeps what
		// was from coming back, nor hides a flood.
		r.mu.Lock()
		records := float64(now.records - prev.records)
		if r.dumps > 0 || r.dumped {
			u.ptop = min(u.ptop, 100*price*records/float64(dt))
		} else if records >= pricedRecords {
			price = float64(now.ptop-prev.ptop) / records
		}
		r.dumped = false
		r.usage = u
		r.mu.Unlock()
		prev = now

		was := g.level
		level, why := g.observe(now.at, u.programs+u.ptop, dt)
		switch {
		case level > was:
			for _, unit := range units[was:level] {
				r.shed(unit, why, u)
			}
		case level < was:
			if err := r.restore(units[level]); err != nil {
				fmt.Fprintf(os.Stderr, "[ptop] node: %s could not be watched again, and stay off: %v\n", units[level].name, err)
				g.move(now.at, was)
			}
		}
	}
}

type spent struct {
	at       time.Time
	programs float64 // ns
	ptop     time.Duration
	rss      uint64
	records  uint64
	failed   bool
}

func (r *Recorder) spent() spent {
	s := spent{at: time.Now()}
	r.mu.Lock() // not beside Close, which unloads the maps
	c, err := r.src.Cost()
	s.records = r.records
	r.mu.Unlock()
	cpu, rss, ok := r.opts.self()
	s.programs, s.ptop, s.rss, s.failed = c.Ns, cpu, rss, err != nil || !ok
	return s
}

// shed takes a unit off. Its time off begins before the detach and ends after
// the attach, so that nothing it missed is outside.
func (r *Recorder) shed(u shedUnit, why pb.NodeShedReason, use usage) {
	r.mu.Lock()
	r.sheds = append(r.sheds, shed{unit: u, from: time.Now(), reason: why})
	r.mu.Unlock()
	r.src.Detach(u.hook)
	fmt.Fprintf(os.Stderr, "[ptop] node: not watching %s: %.1f%% of a core (programs %.1f%%, ptop %.1f%%), over the budget of %.3g%%\n",
		u.name, use.programs+use.ptop, use.programs, use.ptop, r.opts.Budget.MaxCPUPct)
}

func (r *Recorder) restore(u shedUnit) error {
	if err := r.src.Attach(u.hook); err != nil {
		return err
	}
	r.mu.Lock()
	for i := range r.sheds {
		if s := &r.sheds[i]; s.unit.hook == u.hook && s.to.IsZero() {
			s.to = time.Now()
		}
	}
	r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "[ptop] node: watching %s again\n", u.name)
	return nil
}

// fitMemory shrinks the ring when ptop's memory is over the budget. What it
// gives up is how far back the ring goes, and the ring says so.
func (r *Recorder) fitMemory(used uint64) {
	r.mu.Lock()
	was := r.ring.maxBytes
	next := smallerRing(was, used, r.opts.Budget.MaxMemoryBytes)
	if next < was {
		r.ring.resize(next)
	}
	r.mu.Unlock()
	if next < was {
		debug.FreeOSMemory()
		fmt.Fprintf(os.Stderr, "[ptop] node: %d MiB of memory, over the budget of %d: the ring now holds %.1f MiB at most\n",
			used>>20, r.opts.Budget.MaxMemoryBytes>>20, float64(next)/(1<<20))
	}
}

// forget drops the losses and sheds that ended before what the ring covers. A
// window that reaches back to them is incomplete without them.
func (r *Recorder) forget() {
	for len(r.losses) > 0 && r.losses[0].before.Before(r.ring.since) {
		r.losses = r.losses[1:]
	}
	kept := r.sheds[:0]
	for _, s := range r.sheds {
		if s.to.IsZero() || !s.to.Before(r.ring.since) {
			kept = append(kept, s)
		}
	}
	r.sheds = kept
}

// coverSheds puts on h what was not watched during the window.
func (r *Recorder) coverSheds(h *pb.DumpHeader, req *pb.DumpRequest, from, to time.Time) {
	var names []string
	for _, s := range r.sheds {
		if s.from.After(to) || !s.to.IsZero() && s.to.Before(from) {
			continue
		}
		out := &pb.NodeShed{Kinds: s.unit.kinds, From: timestamppb.New(s.from), Reason: s.reason}
		if !s.to.IsZero() {
			out.To = timestamppb.New(s.to)
		}
		h.Sheds = append(h.Sheds, out)
		for _, k := range s.unit.kinds {
			if wantsKind(req, k) {
				h.Complete = false
			}
		}
		if !strings.Contains(strings.Join(names, ","), s.unit.name) {
			names = append(names, s.unit.name)
		}
	}
	if len(names) == 0 {
		return
	}
	p := proto.Clone(h.Probe).(*pb.ProbeInfo)
	p.State = pb.ProbeState_PROBE_STATE_PARTIAL
	p.Detail = strings.TrimPrefix(p.Detail+"; not watched for part of the window, to stay within the budget: "+strings.Join(names, ", "), "; ")
	h.Probe = p
}

// Budget is what node mode may cost, and does.
func (r *Recorder) Budget() *pb.NodeBudget {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.budget()
}

func (r *Recorder) budget() *pb.NodeBudget {
	b := &pb.NodeBudget{
		MaxCpuPct: r.opts.Budget.MaxCPUPct, MaxMemoryBytes: r.opts.Budget.MaxMemoryBytes,
		Method: costMethod, ShedOrder: shedNames(),
	}
	if u := r.usage; u.known {
		b.ProgramsCpuPct, b.PtopCpuPct, b.MemoryBytes = &u.programs, &u.ptop, &u.memory
	}
	return b
}
