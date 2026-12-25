package collector

import (
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// DNSHeldMost is how long node mode waits, at most, to tell a name that did not
// exist from a step of a search list's walk.
const DNSHeldMost = 10 * time.Second

// DNSFailed is a query that failed, as node mode records it (#237).
type DNSFailed struct {
	CgroupID uint64
	Weight   uint32 // the queries it stands for
	At       uint64 // when it had failed: its answer, or the end of its wait
	Outcome  DNSOutcome
	Rcode    string // DNSOtherError's
	Errno    string // DNSSocketError's
	QType    string
	Resolver string
	Name     string // an address asked for in reverse is masked
}

// DNSMatcher finds the failures among the DNS messages of every process on the
// machine, with a target's rules. One goroutine at a time.
type DNSMatcher struct {
	agg    *dnsAgg
	failed func(DNSFailed)
	since  uint64 // queries sent before it are not followed

	cgroup uint64 // of the message being added
	weight uint32
}

// NewDNSMatcher calls failed for each failure, once it is told from a step of a
// walk.
func NewDNSMatcher(failed func(DNSFailed)) *DNSMatcher {
	m := &DNSMatcher{failed: failed}
	m.reset()
	return m
}

func (m *DNSMatcher) reset() {
	untracked := uint64(0)
	if m.agg != nil {
		untracked = m.agg.out.Untracked
	}
	m.agg = newDNSAgg()
	m.agg.node, m.agg.out.Untracked = m, untracked
}

// Add takes one message.
func (m *DNSMatcher) Add(e bpf.NodeDNSEvent) {
	if e.Kind == bpf.DNSQuery && e.TsNs < m.since {
		return
	}
	m.cgroup, m.weight = e.CgroupID, e.Factor
	m.agg.add(e.DNSEvent)
}

// Advance ends the waits that were over by now: every message of before it has
// been added.
func (m *DNSMatcher) Advance(now uint64) { m.agg.advance(now) }

// Forget lets go of every query sent before since: some of their answers were
// not seen, and would read as timeouts.
func (m *DNSMatcher) Forget(since uint64) {
	m.since = since
	m.reset()
}

// Held yields the names that did not exist and may yet be steps of a walk.
func (m *DNSMatcher) Held(yield func(DNSFailed) bool) {
	for _, forms := range m.agg.absent {
		for _, f := range forms {
			if !yield(f.q.failure(DNSNXDomain, "", f.at)) {
				return
			}
		}
	}
}

// Untracked is how many queries there was no room to follow.
func (m *DNSMatcher) Untracked() uint64 { return m.agg.out.Untracked }

func (q *dnsQuery) failure(o DNSOutcome, detail string, at uint64) DNSFailed {
	f := DNSFailed{CgroupID: q.cgroup, Weight: max(q.weight, 1), At: at, Outcome: o,
		QType: DNSTypeName(q.qtype), Name: maskDNSName(q.name)}
	if q.resolver.IsValid() {
		f.Resolver = q.resolver.String()
	}
	switch o {
	case DNSOtherError:
		f.Rcode = detail
	case DNSSocketError:
		f.Errno = detail
	}
	return f
}
