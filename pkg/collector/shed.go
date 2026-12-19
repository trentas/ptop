package collector

import (
	"reflect"
	"sync"
	"sync/atomic"
)

// Fair shedding on the bus: which value a full subscription queue gives up
// (#108). internal/serve does the same thing one layer down, on the mapped
// stream events; the reasoning is written out there.
//
// The short version: the axes do not arrive at comparable rates. A periodic
// snapshot is one value per tick; a per-occurrence event is one value per thing
// the target did, and the Go allocation probe can emit hundreds of thousands a
// second. Drop-when-full then means the flood owns the queue and the
// once-a-second CpuSample never fits — the consumer ends up with no CPU axis
// at all, which reads as an idle process rather than as a gap.

// publish offers v on a collector's own output channel, applying the same
// reserve the bus applies one layer up (#121).
//
// This hop was the one place the policy was missing, and it is the first one a
// value passes: a collector that emits both classes writes them to ONE channel,
// so `select { case ch <- v: default: }` lets the flood own all 64 slots and the
// collector's own timer-driven snapshot — built correctly, out of the kernel
// aggregate — is thrown away on the way out. Measured on a C target allocating
// ~700k times a second: every heap snapshot carried a call site and an alloc
// rate, and roughly half never left the collector, with the survivors starved
// again downstream. What reached the consumer was a heap axis of zeros, which
// reads as a process that did not allocate.
//
// Returns false when v was shed, so a caller that counts drops can.
//
// A value shed is counted (#272), per channel and per value type, and Set.Shed
// reads the counts per probe. The count is only taken on the way out, so a
// value that fits pays nothing for it.
func publish(ch chan interface{}, v interface{}) bool {
	if isPerOccurrenceValue(v) && len(ch) >= perOccurrenceLimitOf(cap(ch)) {
		countShed(ch, v)
		return false
	}
	select {
	case ch <- v:
		return true
	default:
		countShed(ch, v)
		return false
	}
}

// shedTallies holds what publish shed, by channel (#272). An entry is made by
// a channel's first shed and removed when its collector's Set stops, so a
// server that watched many targets holds nothing for the ones that are gone.
//
// The key is the receive-only view, the one Subscribe hands out: an interface
// holding chan T and one holding <-chan T are different keys for one channel.
var shedTallies sync.Map // <-chan interface{} → *shedTally

// shedGen moves on every shed anywhere. A reader that saw it unchanged has
// nothing new to read.
var shedGen atomic.Uint64

type shedTally struct {
	mu     sync.Mutex
	byType map[reflect.Type]uint64
}

func countShed(ch chan interface{}, v interface{}) {
	var key <-chan interface{} = ch
	t, ok := shedTallies.Load(key)
	if !ok {
		t, _ = shedTallies.LoadOrStore(key, &shedTally{byType: make(map[reflect.Type]uint64)})
	}
	st := t.(*shedTally)
	st.mu.Lock()
	st.byType[reflect.TypeOf(v)]++
	st.mu.Unlock()
	shedGen.Add(1)
}

// shedOf adds what ch shed to into, by value type.
func shedOf(ch <-chan interface{}, into map[reflect.Type]uint64) {
	t, ok := shedTallies.Load(ch)
	if !ok {
		return
	}
	st := t.(*shedTally)
	st.mu.Lock()
	for typ, n := range st.byType {
		into[typ] += n
	}
	st.mu.Unlock()
}

// forgetShed drops ch's tally.
func forgetShed(ch <-chan interface{}) { shedTallies.Delete(ch) }

// ShedGeneration moves whenever any collector sheds a value: a cheap test of
// whether Set.Shed can have changed.
func ShedGeneration() uint64 { return shedGen.Load() }

// ShedCount is how many values of one type a probe's collectors shed from
// their own queues, cumulative since they started (#272). Their consumer fell
// behind, and per-occurrence values give way first (#121), so the probe's
// section undercounts by them.
type ShedCount struct {
	Probe string       // a Subsystem* name, or "context", "host", "cost", "filtercheck"
	Type  reflect.Type // the values' type: collector.FSEvent, []collector.LockEntry, …
	Count uint64
}

// perOccurrenceLimitOf is the share of a queue of size n that an
// unbounded-rate value may occupy; the rest is reserved for snapshots.
func perOccurrenceLimitOf(n int) int {
	if lim := n * 3 / 4; lim > 0 {
		return lim
	}
	return 1 // a queue this small has nothing to reserve
}

// isPerOccurrenceValue reports whether a published value is emitted once per
// thing the target did, rather than on the collector's own timer. Only these
// can flood, so only these are held back from the reserve.
func isPerOccurrenceValue(v interface{}) bool {
	switch v.(type) {
	case HeapEvent, // one per allocation — the flood this exists for
		FDEvent,
		TimelineEvent,
		NetError,
		FSEvent,
		SignalEvent,
		TLSPayload,
		ProcLifecycleEvent,
		SecurityEvent:
		return true
	default:
		// Snapshots — CpuSample, MemStats, HeapStats, []ThreadInfo,
		// []LockEntry, []NetConn, []FDEntry, IOWaitSample,
		// IOThroughputSample, IOEBPFSnapshot, ProcContext, []SyscallEvent —
		// OOMKill, which is per occurrence but one per kill and the record of
		// a death (#241) — and anything added later, which is the safe default: a new value is
		// protected from shedding rather than silently starved.
		return false
	}
}
