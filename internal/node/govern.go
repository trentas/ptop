package node

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"slices"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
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
	units, hard := r.shedUnits()
	b := r.opts.Budget
	g := newGovernor(b, len(units), hard, time.Now())
	g.spare = r.spareForCapture
	t := time.NewTicker(b.Every)
	defer t.Stop()
	maps := r.src.MapBytes() // allocated whole at the load
	price := float64(recordPrice)
	prev := r.spent()
	var drained <-chan struct{} // since the last shed; nil once a whole reading is past it
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
		}
		// Asked before the reading: the one that holds the end of it is the
		// last that settles.
		g.settling = drained != nil
		select {
		case <-drained:
			drained = nil
		default:
		}
		now := r.spent()
		dt := now.at.Sub(prev.at)
		skip := now.failed || prev.failed || dt <= 0
		u := usage{
			programs: 100 * (now.programs - prev.programs) / float64(dt),
			ptop:     100 * float64(now.ptop-prev.ptop) / float64(dt),
			memory:   now.rss + maps, known: true,
			capture: 100 * float64(now.capture-prev.capture) / float64(dt),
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
		if u.memory+now.captureRSS > b.MaxMemoryBytes {
			r.spareForCapture()
		}
		if r.reunit && g.level == 0 {
			units, hard = r.shedUnits()
			g.units, g.hard, r.reunit = len(units), hard, false
			maps = r.src.MapBytes() // a class that came on may have loaded its own
		}
		g.own = ownCost(units, now.own, prev.own, dt)
		was := g.level
		level, why := g.observe(now.at, u.programs+u.ptop+u.capture, dt)
		r.room = room{level: level, known: true}
		r.room.free, r.room.pct = g.free()
		r.mu.Unlock()
		if b.Reading != nil {
			b.Reading(u.programs+u.ptop+u.capture, level)
		}
		prev = now

		switch {
		case level > was:
			r.shed(units[was:level], why, u)
			drained = r.drained(burstReadings * b.Every)
		case level < was:
			if err := r.restore(units[level]); err != nil {
				fmt.Fprintf(os.Stderr, "[ptop] node: %s could not be watched again, and stay off: %v\n", units[level].name, err)
				g.move(now.at, was)
			}
		}
	}
}

// ownCost is what each unit's hooks say they cost between two readings, in % of a core.
func ownCost(units []shedUnit, now, prev map[bpf.NodeHook]float64, dt time.Duration) []float64 {
	own := make([]float64, len(units))
	for i, u := range units {
		for _, h := range u.hooks {
			own[i] += 100 * max(0, now[h]-prev[h]) / float64(dt)
		}
	}
	return own
}

// shedUnits are the units of what is watched, and how many of them a hard stop
// takes: all but the execs.
func (r *Recorder) shedUnits() (units []shedUnit, hard int) {
	for _, u := range shedOrder {
		// One that is not on is a gap, or not wanted, and costs nothing.
		u.hooks = slices.DeleteFunc(slices.Clone(u.hooks), func(h bpf.NodeHook) bool { return !r.src.Attached(h) })
		if len(u.hooks) == 0 {
			continue
		}
		u.kinds = kindsOfHooks(u.hooks...)
		units = append(units, u)
		if u.name != shedOrder[len(shedOrder)-1].name {
			hard = len(units)
		}
	}
	return units, hard
}

// drained is closed once ptop has read all that the kernel holds now, or after
// limit: a reader that never gets to the end has a load that is still on.
func (r *Recorder) drained(limit time.Duration) <-chan struct{} {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	go func() {
		defer cancel()
		_ = r.sync(ctx) // an error is no more to wait for
	}()
	return ctx.Done()
}

type spent struct {
	at       time.Time
	programs float64                  // ns
	own      map[bpf.NodeHook]float64 // of that, by the hooks that tell theirs
	ptop     time.Duration
	rss      uint64
	records  uint64
	failed   bool

	capture    time.Duration // the triggers' captures, and their programs
	captureRSS uint64
}

func (r *Recorder) spent() spent {
	s := spent{at: time.Now()}
	r.mu.Lock() // not beside Close, which unloads the maps
	c, err := r.src.Cost()
	s.records = r.records + r.dns.records.Load()
	cap := r.captureSpent()
	s.capture, s.captureRSS = cap.cpu+cap.programs+r.dbSpent, cap.rss+r.dbBytes+r.startups.mapped()+r.interference.mapped()+r.credentials.mapped()
	r.mu.Unlock()
	cpu, rss, ok := r.opts.self()
	s.programs, s.own, s.ptop, s.rss, s.failed = c.Ns, c.Own, cpu, rss, err != nil || !ok
	return s
}

// shed takes units off. Their time off begins before the detach and ends after
// the attach, so that nothing they missed is outside.
func (r *Recorder) shed(units []shedUnit, why pb.NodeShedReason, use usage) {
	now := r.clock.now()
	r.mu.Lock()
	for _, u := range units {
		s := shed{unit: u, from: now, reason: why}
		if slices.Contains(u.hooks, bpf.NodeHookDNS) {
			s.from = s.from.Add(-dnsBefore)
		}
		r.sheds = append(r.sheds, s)
	}
	r.mu.Unlock()
	// The DNS lane last: the kernel takes ~0.4s to let it go.
	for _, u := range slices.Backward(units) {
		for _, h := range u.hooks {
			r.src.Detach(h)
		}
		if slices.Contains(u.hooks, bpf.NodeHookDNS) {
			r.dns.forget()
		}
	}
	for _, u := range units {
		fmt.Fprintf(os.Stderr, "[ptop] node: not watching %s: %.1f%% of a core (programs %.1f%%, ptop %.1f%%), over the budget of %.3g%%\n",
			u.name, use.programs+use.ptop, use.programs, use.ptop, r.opts.Budget.MaxCPUPct)
	}
}

func (r *Recorder) restore(u shedUnit) error {
	r.mu.Lock()
	i, _ := kindOf(u.kinds[0])
	gone := r.rings[i.class] == nil // its class was on for a trigger that is no more
	r.mu.Unlock()
	if gone {
		u.hooks = nil
	}
	for _, h := range u.hooks {
		if err := r.src.Attach(h); err != nil {
			for _, h := range u.hooks {
				r.src.Detach(h)
			}
			return err
		}
	}
	r.mu.Lock()
	for i := range r.sheds {
		if s := &r.sheds[i]; s.unit.name == u.name && s.to.IsZero() {
			s.to = r.clock.now()
			if slices.Contains(u.hooks, bpf.NodeHookDNS) {
				s.to = s.to.Add(collector.DNSTimeout)
			}
		}
	}
	r.mu.Unlock()
	fmt.Fprintf(os.Stderr, "[ptop] node: watching %s again\n", u.name)
	return nil
}

// fitMemory shrinks the rings, by the same share, when ptop's memory is over
// the budget. What they give up is how far back they go, and they say so.
func (r *Recorder) fitMemory(used uint64) {
	r.mu.Lock()
	was := 0
	for _, g := range r.rings {
		was += g.maxBytes
	}
	next := smallerRing(was, used, r.opts.Budget.MaxMemoryBytes)
	if next < was {
		for _, g := range r.rings {
			g.resize(max(int(int64(g.maxBytes)*int64(next)/int64(was)), MinRingBytes))
		}
	}
	r.mu.Unlock()
	if next < was {
		debug.FreeOSMemory()
		fmt.Fprintf(os.Stderr, "[ptop] node: %d MiB of memory, over the budget of %d: the rings now hold %.1f MiB at most\n",
			used>>20, r.opts.Budget.MaxMemoryBytes>>20, float64(next)/(1<<20))
	}
}

// forget drops the losses and sheds that ended before what the rings cover. A
// window that reaches back to them is incomplete without them.
func (r *Recorder) forget() {
	var since time.Time // the ring that goes back furthest
	for _, g := range r.rings {
		if since.IsZero() || g.since.Before(since) {
			since = g.since
		}
	}
	for _, f := range r.fires { // a window being kept
		if f.open && f.from.Before(since) {
			since = f.from
		}
	}
	for len(r.losses) > 0 && r.losses[0].before.Before(since) {
		r.losses = r.losses[1:]
	}
	kept := r.sheds[:0]
	for _, s := range r.sheds {
		if s.to.IsZero() || !s.to.Before(since) {
			kept = append(kept, s)
		}
	}
	r.sheds = kept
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
