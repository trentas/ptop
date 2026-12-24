package node

import (
	"encoding/binary"
	"iter"
	"time"
)

// ring holds the last events, as they go on the wire, bounded by the memory it
// takes and by age.
//
// They are packed into segments with no pointers in them. An allocation per
// event cost twice its bytes in a ring of small events, and the garbage
// collector's headroom doubled that again: 64 MiB of events took 200.
type ring struct {
	maxBytes int
	maxAge   time.Duration
	// disorder is how far from sorted two records can be. Zero is a second:
	// each CPU takes its time before its place in the kernel's ring.
	disorder time.Duration

	segs  []*segment
	bytes int // of every segment's buffer
	n     int // events held
	// since: everything recorded after it is held.
	since time.Time
}

// segment is a run of events: each its time (Unix ns), its length, its bytes.
type segment struct {
	buf  []byte // appended to within its capacity, never rewritten
	head int    // the oldest event held
	n    int
}

const (
	frameBytes = 12
	maxSegment = 1 << 20
)

func (r *ring) add(at time.Time, msg []byte) {
	need := frameBytes + len(msg)
	if len(r.segs) == 0 || cap(r.tail().buf)-len(r.tail().buf) < need {
		size := max(min(r.maxBytes/8, maxSegment), need)
		for len(r.segs) > 0 && r.bytes+size > r.maxBytes {
			r.evictHead()
		}
		if size > r.maxBytes {
			r.evicted(at)
			return
		}
		r.segs = append(r.segs, &segment{buf: make([]byte, 0, size)})
		r.bytes += size
	}
	t := r.tail()
	t.buf = binary.LittleEndian.AppendUint64(t.buf, uint64(at.UnixNano()))
	t.buf = binary.LittleEndian.AppendUint32(t.buf, uint32(len(msg)))
	t.buf = append(t.buf, msg...)
	t.n++
	r.n++
	r.expire(at)
}

// resize changes the ring's bound, evicting what is past it.
func (r *ring) resize(maxBytes int) {
	r.maxBytes = maxBytes
	for len(r.segs) > 0 && r.bytes > r.maxBytes {
		r.evictHead()
	}
}

func (r *ring) evictHead() {
	for r.segs[0].n > 0 {
		r.evict()
	}
	r.dropHead()
}

func (r *ring) tail() *segment { return r.segs[len(r.segs)-1] }

func (s *segment) at(off int) (at time.Time, msg []byte, next int) {
	n := int(binary.LittleEndian.Uint32(s.buf[off+8:]))
	next = off + frameBytes + n
	return time.Unix(0, int64(binary.LittleEndian.Uint64(s.buf[off:]))), s.buf[off+frameBytes : next : next], next
}

// expire drops what is older than the ring's age.
func (r *ring) expire(now time.Time) {
	for len(r.segs) > 0 {
		s := r.segs[0]
		if s.n == 0 {
			r.dropHead()
			continue
		}
		if at, _, _ := s.at(s.head); now.Sub(at) <= r.maxAge {
			return
		}
		r.evict()
	}
}

// evict drops the oldest event, which is in the first segment.
func (r *ring) evict() {
	s := r.segs[0]
	at, _, next := s.at(s.head)
	s.head = next
	s.n--
	r.n--
	r.evicted(at)
}

func (r *ring) evicted(at time.Time) {
	if at.After(r.since) {
		r.since = at
	}
}

func (r *ring) dropHead() {
	r.bytes -= cap(r.segs[0].buf)
	r.segs[0] = nil
	r.segs = r.segs[1:]
}

// live yields the events held, oldest first. The bytes stay as they are once
// the ring has moved on.
func (r *ring) live() iter.Seq2[time.Time, []byte] {
	return r.between(time.Time{}, time.Unix(1<<40, 0))
}

// between is live without the segments that lie outside the window. Those at
// its ends come whole.
func (r *ring) between(from, to time.Time) iter.Seq2[time.Time, []byte] {
	disorder := max(r.disorder, time.Second)
	return func(yield func(time.Time, []byte) bool) {
		for i, s := range r.segs {
			if i+1 < len(r.segs) && r.segs[i+1].starts().Before(from.Add(-disorder)) {
				continue
			}
			if s.starts().After(to.Add(disorder)) {
				return
			}
			for off := s.head; off < len(s.buf); {
				at, msg, next := s.at(off)
				if !yield(at, msg) {
					return
				}
				off = next
			}
		}
	}
}

// starts is the time of the first event a segment still holds. An empty one
// is the ring's last, being filled.
func (s *segment) starts() time.Time {
	if s.head >= len(s.buf) {
		return time.Time{}
	}
	at, _, _ := s.at(s.head)
	return at
}
