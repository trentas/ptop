package collector

import (
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// DNS as the target sees it (#237): each query it sends is matched with the
// response it reads, and counted once, by what became of it. Build-tag-free:
// everything the kernel does not decide is decided here, over records.
//
// Every send is a query of its own. A library that asks again after its
// timeout has made two: the first timed out, the second was answered, and the
// second is a retransmit.

const (
	// DNSTimeout is the stated wait: a query with no response read within it
	// timed out. It is the resolver libraries' own default.
	DNSTimeout = 5 * time.Second

	// dnsAgain is how long the same question must have gone unanswered for a
	// send with another id to be the same question again. Go's resolver takes a
	// new id for each attempt; two threads asking at once are two questions.
	dnsAgain = time.Second
	// dnsForget is how long a query with no answer is remembered past its
	// wait: for an answer that comes late, and for the question asked again.
	dnsForget = 30 * time.Second
	// dnsFormGap is how soon the next form of a name follows the last answer
	// in a walk of the search list.
	dnsFormGap = 2 * time.Second

	dnsMaxTracked   = 16384 // queries with no answer yet, and as many timed out
	dnsMaxRows      = 512   // (resolver, type, outcome, detail)
	dnsMaxNames     = 2048  // names of one kind of failure
	dnsMaxForms     = 64    // names that did not exist, by first label
	dnsMaxNodeForms = 1024  // the same, of a process that may be the node's cache
	dnsMaxSameID    = 16    // queries of one socket and id
	dnsMaxResends   = 8     // unanswered sends of one question
	dnsHistBuckets  = 32
	// DNSSearchBuckets is the length of DNSSearch.Buckets.
	DNSSearchBuckets = 8
)

// dnsLog2 is a histogram of 32 buckets of a time: bucket i is [2^i, 2^(i+1))
// µs, bucket 0 also what is under 1 µs.
func dnsLog2(ns uint64) int {
	us := ns / 1000
	if us == 0 {
		return 0
	}
	return min(bits.Len64(us)-1, dnsHistBuckets-1)
}

type dnsState uint8

const (
	dnsWaiting dnsState = iota
	dnsTimedOut
	dnsSettled // answered, or failed at the socket
)

// dnsQuery is one send.
type dnsQuery struct {
	ts       uint64
	sock     uint64
	tgid     uint32
	tid      uint32
	index    uint8
	id       uint16
	cgroup   uint64 // node mode's alone
	weight   uint32
	resolver netip.Addr
	name     string // as asked, in lower case, whatever it holds
	qtype    uint16
	state    dnsState
	// moot: another resolver, asked the same at once, answered (musl).
	moot bool
}

type dnsSockID struct {
	sock uint64
	id   uint16
}

type dnsQuestion struct {
	tgid  uint32
	name  string
	qtype uint16
}

type dnsFormKey struct {
	tgid  uint32
	label string
}

// dnsAbsent is a name that did not exist, waiting to be told a search list's
// miss from a failure.
type dnsAbsent struct {
	name    string
	qtype   uint16
	at      uint64 // of its answer
	until   uint64
	q       *dnsQuery
	row     *DNSRow
	failure *DNSName
}

type dnsRowKey struct {
	resolver netip.Addr
	qtype    uint16
	outcome  DNSOutcome
	detail   string
}

type dnsNames struct {
	rows     map[string]*DNSName
	overflow uint64 // queries of names past the cap
}

// dnsAgg is the target's queries since the attach. One goroutine at a time.
type dnsAgg struct {
	out     DNS // the counters; the lists are built by snapshot
	rows    map[dnsRowKey]*DNSRow
	names   map[DNSOutcome]*dnsNames
	search  map[uint16]*DNSSearch
	bySock  map[dnsSockID][]*dnsQuery
	asked   map[dnsQuestion][]*dnsQuery // unanswered, oldest first
	absent  map[dnsFormKey][]*dnsAbsent
	waiting []*dnsQuery // by send, oldest first, the settled ones until compacted
	open    int         // of waiting, not settled
	past    []*dnsQuery // timed out, until forgotten
	swept   uint64
	node    *DNSMatcher // nil: a target's
	// A target's alone (#217): what it asked, the addresses it was answered,
	// and the answer each thread read last, until its records come.
	zones *dnsZones
	peers *connNames
	named map[uint32]dnsNamed
}

// newTargetDNSAgg is a target's, whose answers name its connections in peers.
func newTargetDNSAgg(peers *connNames) *dnsAgg {
	a := newDNSAgg()
	a.zones, a.peers, a.named = newDNSZones(), peers, map[uint32]dnsNamed{}
	return a
}

func newDNSAgg() *dnsAgg {
	return &dnsAgg{
		out:    DNS{TimeoutNs: uint64(DNSTimeout), RetransmitGaps: make([]uint64, dnsHistBuckets)},
		rows:   map[dnsRowKey]*DNSRow{},
		names:  map[DNSOutcome]*dnsNames{},
		search: map[uint16]*DNSSearch{},
		bySock: map[dnsSockID][]*dnsQuery{},
		asked:  map[dnsQuestion][]*dnsQuery{},
		absent: map[dnsFormKey][]*dnsAbsent{},
	}
}

// dnsNamed is an answer read, whose records come in the event behind it.
type dnsNamed struct {
	sock uint64
	id   uint16
	name string
	at   uint64
}

// add takes one record.
func (a *dnsAgg) add(e bpf.DNSEvent) {
	switch e.Kind {
	case bpf.DNSQuery:
		a.query(e)
	case bpf.DNSResponse:
		a.response(e)
	case bpf.DNSUnsent:
		a.unsent(e)
	case bpf.DNSBroken:
		a.broken(e)
	case bpf.DNSOpaque:
		a.opaque(e)
	case bpf.DNSAnswers:
		a.records(e)
	}
}

// learn awaits the records of an answer: the addresses it gave the process
// that read it. The program sends them when there are any (dns.bpf.c, answers),
// and counts the ones it had no room for.
func (a *dnsAgg) learn(name string, qtype uint16, e bpf.DNSEvent) {
	if a.named == nil || (qtype != 1 && qtype != 28) {
		return
	}
	if o, _ := dnsOutcome(e); o != DNSAnswered {
		return
	}
	if len(a.named) >= dnsMaxTracked {
		clear(a.named) // of threads whose records were lost
	}
	a.named[e.TID] = dnsNamed{e.Sock, e.ID, maskDNSName(name), e.TsNs}
}

func (a *dnsAgg) records(e bpf.DNSEvent) {
	n, ok := a.named[e.TID]
	delete(a.named, e.TID)
	if !ok || n.sock != e.Sock || n.id != e.ID {
		a.peers.missed(e.TsNs)
		return
	}
	addrs, whole := parseDNSAnswers(e.Answers, int(e.ANCount))
	if !whole {
		a.peers.missed(n.at)
	}
	a.peers.resolved(e.TGID, n.name, n.at, addrs)
}

func (a *dnsAgg) query(e bpf.DNSEvent) {
	name, qtype, ok := parseDNSQuestion(e.Question)
	if !ok {
		a.out.Unread++
		return
	}
	q := &dnsQuery{ts: e.TsNs, sock: e.Sock, tgid: e.TGID, tid: e.TID, index: e.Index,
		id: e.ID, resolver: dnsAddr(e.Family, e.Addr), name: name, qtype: qtype}
	if a.node != nil {
		q.cgroup, q.weight = a.node.cgroup, a.node.weight
	}
	a.out.Queries++
	if e.TCP {
		a.out.TCPQueries++
	}
	if a.zones != nil {
		a.zones.query(q.name)
	}
	k := dnsQuestion{q.tgid, q.name, q.qtype}
	if gap, again := resent(a.asked[k], q); again {
		a.out.Retransmits++
		a.out.RetransmitGapSumNs += gap
		a.out.RetransmitGaps[dnsLog2(gap)]++
	}
	a.nextForm(q)

	if a.open >= dnsMaxTracked {
		a.out.Untracked++
		return
	}
	id := dnsSockID{q.sock, q.id}
	if len(a.bySock[id]) >= dnsMaxSameID {
		a.out.Untracked++
		return
	}
	a.bySock[id] = append(a.bySock[id], q)
	sends := append(a.asked[k], q)
	if len(sends) > dnsMaxResends {
		sends = sends[len(sends)-dnsMaxResends:]
	}
	a.asked[k] = sends
	a.waiting = append(a.waiting, q)
	a.open++
	if len(a.waiting) > 2*a.open+1024 {
		kept := make([]*dnsQuery, 0, a.open)
		for _, p := range a.waiting {
			if p.state == dnsWaiting {
				kept = append(kept, p)
			}
		}
		a.waiting = kept
	}
}

// settle ends a query that waited: it was answered, or can not be.
func (a *dnsAgg) settle(q *dnsQuery) {
	if q.state == dnsWaiting {
		a.open--
	}
	q.state = dnsSettled
	a.unlink(q)
}

// resent says whether q asks again what one of sends asked and had no answer
// to, and how long after it. Asking several resolvers at once, as musl does,
// is not asking again.
func resent(sends []*dnsQuery, q *dnsQuery) (uint64, bool) {
	for i := len(sends) - 1; i >= 0; i-- {
		p := sends[i]
		if p.resolver != q.resolver || q.ts < p.ts {
			continue
		}
		gap := q.ts - p.ts
		return gap, p.id == q.id || gap >= uint64(dnsAgain)
	}
	if n := len(sends); n > 0 && q.ts >= sends[n-1].ts {
		gap := q.ts - sends[n-1].ts
		return gap, gap >= uint64(dnsAgain)
	}
	return 0, false
}

func (a *dnsAgg) response(e bpf.DNSEvent) {
	name, qtype, named := "", uint16(0), false
	if len(e.Question) > 0 {
		if name, qtype, named = parseDNSQuestion(e.Question); !named {
			a.out.Unread++
			return
		}
		a.learn(name, qtype, e)
	}
	resolver := dnsAddr(e.Family, e.Addr)
	var q, late *dnsQuery
	waiting := 0
	same := a.bySock[dnsSockID{e.Sock, e.ID}]
	for _, p := range same {
		if p.resolver != resolver || (named && (p.name != name || p.qtype != qtype)) || p.ts > e.TsNs {
			continue
		}
		if p.state == dnsWaiting && e.TsNs-p.ts <= uint64(DNSTimeout) {
			q = p
			waiting++
		} else {
			late = p
		}
	}
	if q == nil {
		if late == nil {
			a.out.Unmatched++ // its query is older than the attach
			if !named {
				a.peers.missed(e.TsNs)
			}
			return
		}
		a.out.LateAnswers++
		if !named {
			a.learn(late.name, late.qtype, e)
		}
		if late.state == dnsWaiting {
			a.count(late, DNSTimedOut, "", late.ts+uint64(DNSTimeout))
		}
		a.settle(late)
		delete(a.asked, dnsQuestion{late.tgid, late.name, late.qtype})
		return
	}
	for _, p := range same {
		if p != q && p.state == dnsWaiting && p.resolver != q.resolver && p.name == q.name && p.qtype == q.qtype {
			p.moot = true
		}
	}
	outcome, detail := dnsOutcome(e)
	row := a.count(q, outcome, detail, e.TsNs)
	if !named {
		a.learn(q.name, q.qtype, e)
	}
	if outcome == DNSAnswered && a.zones != nil {
		a.zones.answered(q.name)
	}
	// Two sends of one id, and one answer: which of them it answers is not
	// known, nor how long it took.
	if waiting == 1 {
		lat := e.TsNs - q.ts
		row.LatencySumNs += lat
		row.LatencyCount++
		if row.LatencyBuckets == nil {
			row.LatencyBuckets = make([]uint64, dnsHistBuckets)
		}
		row.LatencyBuckets[dnsLog2(lat)]++
	}
	a.settle(q)
	delete(a.asked, dnsQuestion{q.tgid, q.name, q.qtype})
	switch outcome {
	case DNSNXDomain:
		a.notThere(q, row, e.TsNs)
	case DNSAnswered, DNSNoData:
		a.found(q)
	case DNSTruncated:
		// Asked again over TCP, which node mode does not read.
		if a.node != nil && e.Flags&0xf == 0 {
			a.found(q)
		}
	}
}

func dnsOutcome(e bpf.DNSEvent) (DNSOutcome, string) {
	if e.Flags&0x0200 != 0 {
		return DNSTruncated, ""
	}
	switch rcode := e.Flags & 0xf; rcode {
	case 0:
		if e.ANCount == 0 {
			return DNSNoData, ""
		}
		return DNSAnswered, ""
	case 2:
		return DNSServFail, ""
	case 3:
		return DNSNXDomain, ""
	case 5:
		return DNSRefused, ""
	default:
		return DNSOtherError, dnsRcodeName(rcode)
	}
}

// unsent takes back the queries of a send that failed.
func (a *dnsAgg) unsent(e bpf.DNSEvent) {
	// The last ones sent, so near the end.
	for i := len(a.waiting) - 1; i >= 0 && a.waiting[i].ts+uint64(DNSTimeout) >= e.TsNs; i-- {
		q := a.waiting[i]
		if q.ts != e.TsNs || q.tid != e.TID || q.sock != e.Sock || q.state != dnsWaiting {
			continue
		}
		if e.Ret >= 0 && int32(q.index) < e.Ret {
			continue // sendmmsg sent the first of them
		}
		a.socketError(q, e.Ret, e.TsNs)
	}
}

// broken fails what the socket had open: its read said no answer will come.
func (a *dnsAgg) broken(e bpf.DNSEvent) {
	for _, q := range a.waiting {
		if q.sock == e.Sock && q.state == dnsWaiting && q.ts <= e.TsNs {
			a.socketError(q, e.Ret, e.TsNs)
		}
	}
}

// opaque ends the queries of an answer that came and could not be read. With no
// id, that is every one the socket has open.
func (a *dnsAgg) opaque(e bpf.DNSEvent) {
	a.peers.missed(e.TsNs)
	for _, q := range a.waiting {
		if q.sock == e.Sock && q.state == dnsWaiting && q.ts <= e.TsNs && (e.Ret < 0 || e.Ret == int32(q.id)) {
			a.count(q, DNSUnread, "", e.TsNs)
			a.settle(q)
			delete(a.asked, dnsQuestion{q.tgid, q.name, q.qtype}) // it had its answer
		}
	}
}

func (a *dnsAgg) socketError(q *dnsQuery, ret int32, at uint64) {
	detail := "unsent"
	switch {
	case ret < 0 && ret > -512:
		detail = errnoName(int(-ret))
	case ret < 0:
		detail = "EINTR" // the kernel's own restart codes
	case ret == 0:
		detail = "closed"
	}
	a.count(q, DNSSocketError, detail, at)
	a.settle(q)
}

// advance ends the waits that were over by now: every record of before it has
// been read.
func (a *dnsAgg) advance(now uint64) {
	for len(a.waiting) > 0 && a.waiting[0].ts+uint64(DNSTimeout) < now {
		q := a.waiting[0]
		a.waiting[0] = nil
		a.waiting = a.waiting[1:]
		if q.state == dnsWaiting {
			q.state = dnsTimedOut
			a.open--
			if q.moot {
				a.count(q, DNSSuperseded, "", now)
			} else {
				a.count(q, DNSTimedOut, "", q.ts+uint64(DNSTimeout))
			}
			a.past = append(a.past, q)
		}
	}
	for len(a.past) > 0 && (a.past[0].ts+uint64(DNSTimeout+dnsForget) < now || len(a.past) > dnsMaxTracked) {
		a.unlink(a.past[0])
		a.unask(a.past[0])
		a.past[0] = nil
		a.past = a.past[1:]
	}
	if now-a.swept > uint64(time.Second) {
		a.swept = now
		for k, forms := range a.absent {
			if forms = a.live(forms, now); len(forms) == 0 {
				delete(a.absent, k)
			} else {
				a.absent[k] = forms
			}
		}
	}
}

func without(s []*dnsQuery, q *dnsQuery) []*dnsQuery {
	for i, p := range s {
		if p == q {
			return append(s[:i:i], s[i+1:]...)
		}
	}
	return s
}

func (a *dnsAgg) unlink(q *dnsQuery) {
	id := dnsSockID{q.sock, q.id}
	if s := without(a.bySock[id], q); len(s) == 0 {
		delete(a.bySock, id)
	} else {
		a.bySock[id] = s
	}
}

func (a *dnsAgg) unask(q *dnsQuery) {
	k := dnsQuestion{q.tgid, q.name, q.qtype}
	if s := without(a.asked[k], q); len(s) == 0 {
		delete(a.asked, k)
	} else {
		a.asked[k] = s
	}
}

// count ends q, at the time given.
func (a *dnsAgg) count(q *dnsQuery, o DNSOutcome, detail string, at uint64) *DNSRow {
	k := dnsRowKey{q.resolver, q.qtype, o, detail}
	row := a.rows[k]
	if row == nil {
		if len(a.rows) >= dnsMaxRows {
			k = dnsRowKey{outcome: o}
			row = a.rows[k]
		}
		if row == nil {
			row = &DNSRow{Outcome: o, Detail: k.detail}
			if k.resolver.IsValid() {
				row.Resolver, row.QType = k.resolver.String(), DNSTypeName(k.qtype)
			}
			a.rows[k] = row
		}
	}
	row.Count++
	switch {
	case !o.Failure():
	case a.node == nil:
		a.failed(o, q.name)
	case o != DNSNXDomain: // which may be a step of a walk
		a.node.failed(q.failure(o, detail, at))
	}
	return row
}

func (a *dnsAgg) failed(o DNSOutcome, name string) {
	n := a.names[o]
	if n == nil {
		n = &dnsNames{rows: map[string]*DNSName{}}
		a.names[o] = n
	}
	shown := maskDNSName(name)
	r := n.rows[shown]
	if r == nil {
		if len(n.rows) >= dnsMaxNames {
			n.overflow++
			return
		}
		r = &DNSName{Name: shown}
		n.rows[shown] = r
	}
	r.Count++
}

// The search list. Asked for an external name, a library with one asks first
// for the name under each of its domains, and each of those does not exist.
// Those answers are how the walk goes on, not failures. A walk is told by its
// names: the one that exists and the ones that did not are forms of one name
// (sameLookup), and each was asked soon after the last was answered.

func (a *dnsAgg) formKey(q *dnsQuery) dnsFormKey {
	label, _, _ := strings.Cut(q.name, ".")
	return dnsFormKey{q.tgid, label}
}

// live drops the forms whose walk is over, and was not one.
func (a *dnsAgg) live(forms []*dnsAbsent, now uint64) []*dnsAbsent {
	kept := forms[:0]
	for _, f := range forms {
		if f.until >= now {
			kept = append(kept, f)
		} else {
			a.lapse(f)
		}
	}
	return kept
}

// lapse is the end of a form that nothing followed: a failure.
func (a *dnsAgg) lapse(f *dnsAbsent) {
	if a.node != nil {
		a.node.failed(f.q.failure(DNSNXDomain, "", f.at))
	}
}

// extend keeps a form until a time. Node mode has to say what failed while
// somebody still asks, and a name asked for in a loop would never lapse.
func (a *dnsAgg) extend(f *dnsAbsent, until uint64) {
	f.until = max(f.until, until)
	if a.node != nil {
		f.until = min(f.until, f.at+uint64(DNSHeldMost))
	}
}

// nextForm keeps the walk q may go on with until q is answered. Any name that
// begins alike will do: of two forms behind unrelated domains, only the name
// they come to tells that they are of one walk.
func (a *dnsAgg) nextForm(q *dnsQuery) {
	for _, f := range a.absent[a.formKey(q)] {
		if f.until >= q.ts {
			a.extend(f, q.ts+uint64(DNSTimeout+dnsFormGap))
		}
	}
}

func (a *dnsAgg) notThere(q *dnsQuery, row *DNSRow, ts uint64) {
	k := a.formKey(q)
	forms := a.live(a.absent[k], ts)
	for _, f := range forms {
		a.extend(f, ts+uint64(dnsFormGap))
	}
	most := dnsMaxForms
	form := &dnsAbsent{name: q.name, qtype: q.qtype, at: ts, until: ts + uint64(dnsFormGap), row: row, q: q}
	if a.node != nil {
		most = dnsMaxNodeForms
	} else {
		form.failure = a.names[DNSNXDomain].rows[maskDNSName(q.name)]
	}
	if len(forms) >= most {
		a.lapse(forms[0])
		forms = forms[1:]
	}
	a.absent[k] = append(forms, form)
}

// found ends a walk: one answer of each form that did not exist, of the same
// type, was a step of it. The rest are another thread's walk.
func (a *dnsAgg) found(q *dnsQuery) {
	k := a.formKey(q)
	steps := map[string]bool{}
	kept := a.absent[k][:0]
	for _, f := range a.absent[k] {
		if f.until < q.ts || f.qtype != q.qtype || steps[f.name] || !sameLookup(f.name, q.name) {
			kept = append(kept, f)
			continue
		}
		steps[f.name] = true
		f.row.SearchPath++
		if f.failure != nil {
			f.failure.SearchPath++
		}
	}
	if len(kept) == 0 {
		delete(a.absent, k)
	} else {
		a.absent[k] = kept
	}
	if len(steps) == 0 {
		return
	}
	s := a.search[q.qtype]
	if s == nil {
		s = &DNSSearch{QType: DNSTypeName(q.qtype), Buckets: make([]uint64, DNSSearchBuckets)}
		a.search[q.qtype] = s
	}
	s.Lookups++
	s.Expansions += uint64(len(steps))
	s.Buckets[min(len(steps), DNSSearchBuckets)-1]++
}

// sameLookup says whether two names are forms of one: one is the other with a
// domain behind it, or they are one name behind two domains of which one ends
// in the other, as a cluster's are (ns.svc.cluster.local, svc.cluster.local).
// Two unrelated domains of a search list are not told: www.a.com and www.b.com
// look the same.
func sameLookup(a, b string) bool {
	if a == b || a == "" || b == "" {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if strings.HasPrefix(b, a+".") {
		return true
	}
	base := 0 // the labels both begin with
	for i := 0; i < len(a) && a[i] == b[i]; i++ {
		if a[i] == '.' {
			base = i + 1
		}
	}
	short, long := a[base:], b[base:]
	return base > 0 && strings.Contains(short, ".") && strings.HasSuffix(long, "."+short)
}

// snapshot is what was counted so far, its lists cut at listCap.
func (a *dnsAgg) snapshot(listCap int) DNS {
	out := a.out
	out.RetransmitGaps = append([]uint64(nil), a.out.RetransmitGaps...)
	out.Pending = uint64(a.open)
	for _, r := range a.rows {
		c := *r
		c.LatencyBuckets = append([]uint64(nil), r.LatencyBuckets...)
		out.Rows = append(out.Rows, c)
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		x, y := &out.Rows[i], &out.Rows[j]
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return fmt.Sprint(x.Resolver, x.QType, x.Outcome, x.Detail) < fmt.Sprint(y.Resolver, y.QType, y.Outcome, y.Detail)
	})
	for o := DNSUnspecified; o < dnsOutcomes; o++ {
		n := a.names[o]
		if n == nil {
			continue
		}
		f := DNSFailure{Outcome: o, OmittedQueries: n.overflow, Overflowed: n.overflow > 0}
		for _, r := range n.rows {
			if r.Count > r.SearchPath {
				f.Names = append(f.Names, *r)
			}
		}
		f.TotalNames = len(f.Names)
		sort.Slice(f.Names, func(i, j int) bool {
			x, y := f.Names[i], f.Names[j]
			if x.failures() != y.failures() {
				return x.failures() > y.failures()
			}
			return x.Name < y.Name
		})
		if listCap > 0 && len(f.Names) > listCap {
			for _, r := range f.Names[listCap:] {
				f.OmittedQueries += r.failures()
			}
			f.Names = f.Names[:listCap:listCap]
		}
		if f.TotalNames > 0 || f.Overflowed {
			out.Failures = append(out.Failures, f)
		}
	}
	for _, s := range a.search {
		c := *s
		c.Buckets = append([]uint64(nil), s.Buckets...)
		out.Search = append(out.Search, c)
	}
	sort.Slice(out.Search, func(i, j int) bool { return out.Search[i].QType < out.Search[j].QType })
	if a.zones != nil {
		a.zones.fill(&out, listCap)
	}
	return out
}

func dnsAddr(family uint16, b [16]byte) netip.Addr {
	if family == 2 {
		return netip.AddrFrom4([4]byte(b[:4]))
	}
	return netip.AddrFrom16(b).Unmap()
}

// writeNameByte writes a character of a name: in lower case, and escaped where
// it is not one to print.
func writeNameByte(b *strings.Builder, c byte) {
	switch {
	case c >= 'A' && c <= 'Z':
		b.WriteByte(c + 'a' - 'A')
	case c <= ' ' || c >= 0x7f || c == '\\':
		fmt.Fprintf(b, "\\%03d", c)
	default:
		b.WriteByte(c)
	}
}

// parseDNSQuestion reads a question as the wire has it: labels, type, class.
// The name comes in lower case, a byte that is no plain character as \DDD.
func parseDNSQuestion(b []byte) (string, uint16, bool) {
	var name strings.Builder
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		if n == 0 {
			if len(b)-i != 4 {
				return "", 0, false
			}
			return name.String(), uint16(b[i])<<8 | uint16(b[i+1]), true
		}
		if n > 63 || i+n > len(b) {
			return "", 0, false
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		for _, c := range b[i : i+n] {
			if c == '.' {
				name.WriteString("\\046") // within a label
				continue
			}
			writeNameByte(&name, c)
		}
		i += n
	}
	return "", 0, false
}

// maskDNSName is a name as ptop emits it. A reverse lookup's holds an address
// the target saw, which ptop does not repeat.
func maskDNSName(name string) string {
	for _, zone := range [...]string{"in-addr.arpa", "ip6.arpa"} {
		if strings.HasSuffix(name, "."+zone) {
			return "*." + zone
		}
	}
	if name == "" {
		return "."
	}
	return name
}

var dnsTypeNames = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX",
	16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 48: "DNSKEY", 52: "TLSA",
	64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA"}

// DNSTypeName is a query type's name, or TYPE<n> (RFC 3597).
func DNSTypeName(t uint16) string {
	if n, ok := dnsTypeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

func dnsRcodeName(r uint16) string {
	if n, ok := map[uint16]string{1: "FORMERR", 4: "NOTIMP", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET",
		9: "NOTAUTH", 10: "NOTZONE"}[r]; ok {
		return n
	}
	return fmt.Sprintf("RCODE%d", r)
}
