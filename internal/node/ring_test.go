package node

import (
	"iter"
	"testing"
	"time"
)

func held(r *ring) (at []time.Time, msgs []string) {
	for t, m := range r.live() {
		at, msgs = append(at, t), append(msgs, string(m))
	}
	return at, msgs
}

func TestRingIsBoundedByBytesAndSaysWhatItCovers(t *testing.T) {
	start := time.Unix(1000, 0)
	at := func(i int) time.Time { return start.Add(time.Duration(i) * time.Second) }
	r := ring{maxBytes: 64 << 10, maxAge: time.Hour, since: start}
	r.add(at(1), make([]byte, 100))
	if a, _ := held(&r); len(a) != 1 || !r.since.Equal(start) {
		t.Fatalf("one: %d held, covering from %v", len(a), r.since)
	}
	var early []byte // as a dump holds it while the ring moves on
	for i := 2; i <= 3000; i++ {
		msg := make([]byte, 100)
		msg[0] = byte(i)
		r.add(at(i), msg)
		if i == 2 {
			for _, m := range r.live() {
				early = m
			}
		}
		memory := 0
		for _, s := range r.segs {
			memory += cap(s.buf)
		}
		if memory != r.bytes || memory > r.maxBytes {
			t.Fatalf("after %d: %d bytes in buffers, %d counted", i, memory, r.bytes)
		}
	}
	a, _ := held(&r)
	// Whole and in order, from the event after the last one evicted.
	if len(a) != r.n || len(a) < 400 || !a[0].Equal(r.since.Add(time.Second)) || !a[len(a)-1].Equal(at(3000)) {
		t.Fatalf("%d held of %d, %v to %v, covering from %v", len(a), r.n, a[0], a[len(a)-1], r.since)
	}
	for i := 1; i < len(a); i++ {
		if !a[i].Equal(a[i-1].Add(time.Second)) {
			t.Fatalf("a gap after %v", a[i-1])
		}
	}
	if early[0] != 2 {
		t.Errorf("an event already taken changed to %d", early[0])
	}
}

func TestRingIsBoundedByAge(t *testing.T) {
	start := time.Unix(1000, 0)
	r := ring{maxBytes: 1 << 20, maxAge: time.Minute, since: start}
	r.add(start.Add(time.Second), []byte("a"))
	r.add(start.Add(30*time.Second), []byte("b"))
	r.expire(start.Add(62 * time.Second))
	if _, m := held(&r); len(m) != 1 || m[0] != "b" || !r.since.Equal(start.Add(time.Second)) {
		t.Errorf("%q held, covering from %v", m, r.since)
	}
	r.expire(start.Add(time.Hour))
	if _, m := held(&r); len(m) != 0 || r.bytes != 0 || r.n != 0 {
		t.Errorf("%d held, %d bytes", len(m), r.bytes)
	}
	r.add(start.Add(2*time.Hour), []byte("c"))
	if _, m := held(&r); len(m) != 1 || m[0] != "c" {
		t.Errorf("after it emptied: %q", m)
	}
}

func TestRingTakesARecordLargerThanItself(t *testing.T) {
	r := ring{maxBytes: 100, maxAge: time.Hour}
	r.add(time.Unix(4, 0), []byte("small"))
	r.add(time.Unix(5, 0), make([]byte, 200))
	if _, m := held(&r); len(m) != 0 || r.bytes != 0 || !r.since.Equal(time.Unix(5, 0)) {
		t.Errorf("%d held, %d bytes, covering from %v", len(m), r.bytes, r.since)
	}
}

func TestBetweenSkipsOnlyWhatIsOutside(t *testing.T) {
	r := ring{maxBytes: 64 << 20, maxAge: time.Hour}
	start := time.Unix(1000, 0)
	const n = 20000
	for i := range n { // 10ms apart, every other one half a second early
		at := start.Add(time.Duration(i) * 10 * time.Millisecond)
		if i%2 == 1 {
			at = at.Add(-500 * time.Millisecond)
		}
		r.add(at, make([]byte, 400))
	}
	if len(r.segs) < 4 {
		t.Fatalf("%d segments: nothing to skip", len(r.segs))
	}
	for _, w := range [][2]time.Duration{{0, time.Hour}, {-time.Hour, 0}, {95 * time.Second, 97 * time.Second}, {190 * time.Second, time.Hour}} {
		from, to := start.Add(w[0]), start.Add(w[1])
		count := func(events iter.Seq2[time.Time, []byte]) (in, all int) {
			for at := range events {
				all++
				if !at.Before(from) && !at.After(to) {
					in++
				}
			}
			return in, all
		}
		want, _ := count(r.live())
		got, seen := count(r.between(from, to))
		if got != want {
			t.Errorf("%v: %d events, want %d", w, got, want)
		}
		if w[0] == 95*time.Second && seen > n/2 {
			t.Errorf("%v: read %d of %d events for %d", w, seen, n, got)
		}
	}
}
