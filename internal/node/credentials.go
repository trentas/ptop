package node

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// Which process fetched a cloud identity's credentials (#225): a request to a metadata address,
// or the open of a file that has them. It is no class of events, and has no ring: its rows are
// kept by interval.

const (
	credentialsEvery = 10 * time.Second
	// credentialsKept is what is kept, a row a program, place and interval. SDKs hold what they
	// fetch for minutes to hours, so that is days, unless something asks all the time.
	credentialsKept = 20000
	defaultAccesses = 100
	mostAccesses    = 1000
	// sessionLasts is the longest a session token is good for.
	sessionLasts = 6 * time.Hour
)

// credTracer is *bpf.NodeCredTracer.
type credTracer interface {
	Next() (bpf.NodeCredAccess, error)
	Lost() (bpf.NodeCredLost, error)
	RunTime() (time.Duration, uint64)
	MapBytes() uint64
	Close() error
}

func openCredTracer() (credTracer, bpf.NodeCredUntold, error) {
	t, untold, err := bpf.OpenNodeCredTracer()
	if err != nil { // not a nil pointer in an interface
		return nil, untold, err
	}
	return t, untold, nil
}

// credKey is what makes two of them alike.
type credKey struct {
	cgroup   uint64
	comm     string
	source   pb.NodeCredentialSource
	place    string
	path     pb.NodeCredentialPath
	identity string
	token    pb.NodeCredentialToken
	netns    uint32
}

type credRow struct {
	credKey
	owner       *pb.NodeOwner
	host        *bool
	count       uint64
	first, last time.Time
}

type credInterval struct {
	from, to time.Time
	rows     []*credRow
	lost     bpf.NodeCredLost
}

type credentials struct {
	r     *Recorder
	timed dbTiming // watch's alone
	bytes atomic.Uint64
	// The governor asks under the recorder's mutex.
	on, drop atomic.Bool

	mu       sync.Mutex
	said     string
	src      credTracer
	untolds  bpf.NodeCredUntold
	past     []*credInterval // the oldest first
	rows     int
	since    time.Time // the open interval's
	lost     bpf.NodeCredLost
	sessions map[uint64]time.Time // by cgroup: when it last asked for a token
	hostNet  uint32               // 0: not known
	sheds    []*pb.NodeShed
	off      string // why there is no tracer
	absence  pb.NodeCountAbsence
	again    time.Time
	wait     time.Duration
}

func newCredentials(r *Recorder) *credentials {
	return &credentials{r: r, sessions: map[uint64]time.Time{}}
}

// open loads the probe.
func (s *credentials) open() {
	src, untold, err := s.r.opts.creds()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.off, s.absence = err.Error(), pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL
		fmt.Fprintf(os.Stderr, "[ptop] node: no fetch of a cloud identity's credentials is seen: %v\n", err)
		return
	}
	s.src, s.untolds, s.off, s.absence, s.lost = src, untold, "", 0, bpf.NodeCredLost{}
	s.since = s.r.clock.now()
	s.bytes.Store(src.MapBytes())
	if n := len(s.sheds); n > 0 && s.sheds[n-1].To == nil {
		s.sheds[n-1] = &pb.NodeShed{From: s.sheds[n-1].From, To: timestamppb.New(s.since), Reason: s.sheds[n-1].Reason} // an answer may hold it
	}
	s.on.Store(true)
}

// untold is what of it cannot be seen, for the probe's detail.
func (s *credentials) untold() (out []string) {
	for _, one := range []struct{ what, why string }{
		{"no fetch of a cloud identity's credentials is seen", s.off},
		{"no request to a metadata address is seen", s.untolds.Requests},
		{"no open of a credential file is seen", s.untolds.Opens},
	} {
		if one.why != "" {
			out = append(out, one.what+": "+one.why)
		}
	}
	return out
}

// mapped is what the probe's maps take, for the budget.
func (s *credentials) mapped() uint64 {
	if s == nil {
		return 0
	}
	return s.bytes.Load()
}

// spare gives the programs up for the budget.
func (s *credentials) spare() bool {
	return s != nil && s.on.Load() && s.drop.CompareAndSwap(false, true)
}

func (s *credentials) watch() {
	defer s.r.wg.Done()
	defer s.close()
	t := time.NewTicker(startupCharge)
	defer t.Stop()
	for {
		select {
		case <-s.r.stop:
			return
		case <-t.C:
		}
		now := s.r.clock.now()
		s.step(now)
		s.mu.Lock()
		if s.src != nil && now.Sub(s.since) >= credentialsEvery {
			s.turn(now)
		}
		var on []timed
		if s.src != nil {
			on = append(on, s.src)
		}
		s.mu.Unlock()
		s.r.charge(&s.timed, on, now)
	}
}

// step does what the budget asked for, and puts it back once it can.
func (s *credentials) step(now time.Time) {
	s.r.mu.Lock()
	calm := s.r.room.level == 0
	s.r.mu.Unlock()
	s.mu.Lock()
	reopen := s.src == nil && s.absence == wasShed && calm && !now.Before(s.again)
	if s.src != nil && s.drop.Load() {
		s.turn(now) // what was seen so far stays
		b := s.r.opts.Budget
		s.wait = min(max(2*s.wait, b.Cooldown), maxBackoff*b.Cooldown)
		s.again = now.Add(s.wait)
		s.sheds = append(s.sheds, &pb.NodeShed{From: timestamppb.New(now), Reason: pb.NodeShedReason_NODE_SHED_REASON_BUDGET})
		if n := len(s.sheds) - startsMost; n > 0 {
			s.sheds = s.sheds[n:]
		}
		s.shut("to stay within the budget", wasShed)
		fmt.Fprintf(os.Stderr, "[ptop] node: not watching who fetches a cloud identity's credentials for %v, to stay within the budget\n", s.wait)
	}
	s.mu.Unlock()
	if reopen {
		s.open()
	}
}

// shut closes the probe. The caller holds mu.
func (s *credentials) shut(why string, absence pb.NodeCountAbsence) {
	if s.src == nil {
		return
	}
	s.off, s.absence = why, absence
	s.bytes.Store(0)
	_ = s.src.Close()
	s.src = nil
	s.on.Store(false)
	s.drop.Store(false)
}

func (s *credentials) close() {
	s.mu.Lock()
	s.shut("closed", 0)
	s.mu.Unlock()
	s.r.charge(&s.timed, nil, s.r.clock.now())
}

// inHost is whether a network namespace is the machine's. nil: not known. The caller holds mu.
func (s *credentials) inHost(ino uint32) *bool {
	if s.hostNet == 0 {
		s.hostNet, _, _ = s.r.owners.netnsOf(1)
	}
	if s.hostNet == 0 || ino == 0 {
		return nil
	}
	is := ino == s.hostNet
	return &is
}

// turn ends the interval and files it. The caller holds mu, and there is a tracer.
func (s *credentials) turn(now time.Time) {
	at := &credInterval{from: s.since, to: now}
	s.since = now
	got, err := s.src.Next()
	lost, lerr := s.src.Lost()
	if lerr == nil {
		at.lost = bpf.NodeCredLost{Requests: lost.Requests - s.lost.Requests, Opens: lost.Opens - s.lost.Opens}
		s.lost = lost
	}
	if err = cmp.Or(err, lerr); err == nil {
		s.said = ""
	} else if err.Error() != s.said {
		s.said = err.Error()
		fmt.Fprintf(os.Stderr, "[ptop] node: cloud identities' credentials: %v\n", err)
	}
	rows := map[credKey]*credRow{}
	file := func(by bpf.NodeCredBy, k credKey, seen bpf.NodeCredSeen) {
		k.cgroup, k.comm, k.netns = by.CgroupID, by.Comm, by.NetNS
		row := &credRow{credKey: k, count: seen.Count, first: s.r.clock.base.Add(seen.FirstAt()), last: s.r.clock.base.Add(seen.LastAt())}
		if had := rows[k]; had != nil { // paths that differ, of one class
			had.add(row)
			return
		}
		row.owner, row.host = s.r.owners.of(k.cgroup), s.inHost(k.netns)
		rows[k] = row
	}
	// The tokens first: what they go with may be in the same interval.
	asked := map[uint64]time.Time{} // the first of this interval
	what := make([]credFor, len(got.Requests))
	for i, q := range got.Requests {
		if what[i] = credentialPath(q.To.Source, q.Method, q.Path); what[i].path == credSession {
			if first := s.r.clock.base.Add(q.FirstAt()); asked[q.CgroupID].IsZero() || first.Before(asked[q.CgroupID]) {
				asked[q.CgroupID] = first
			}
		}
	}
	for i, q := range got.Requests {
		source := pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_METADATA
		if q.To.Source == bpf.NodeCredContainer {
			source = pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_CONTAINER
		}
		k := credKey{source: source, place: q.To.Addr.String(), path: what[i].path, identity: what[i].identity}
		if what[i].sessions {
			k.token = pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_UNKNOWN
			last := s.r.clock.base.Add(q.LastAt())
			before, now := s.sessions[q.CgroupID], asked[q.CgroupID]
			if !before.IsZero() && last.Sub(before) <= sessionLasts || !now.IsZero() && !now.After(last) {
				k.token = pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_REQUESTED
			}
		}
		file(q.NodeCredBy, k, q.NodeCredSeen)
	}
	for _, o := range got.Opens {
		source := pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_TOKEN_FILE
		if o.File.Source == bpf.NodeCredStaticFile {
			source = pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_CREDENTIAL_FILE
		}
		file(o.NodeCredBy, credKey{source: source, place: o.File.Path}, o.NodeCredSeen)
	}
	for _, row := range rows {
		at.rows = append(at.rows, row)
		if row.path == credSession && row.last.After(s.sessions[row.cgroup]) {
			s.sessions[row.cgroup] = row.last
		}
	}
	for id, last := range s.sessions {
		if now.Sub(last) > sessionLasts {
			delete(s.sessions, id)
		}
	}
	// An interval with nothing in it goes on from the one before.
	if n := len(s.past); n > 0 && len(at.rows) == 0 && at.lost == (bpf.NodeCredLost{}) && len(s.past[n-1].rows) == 0 &&
		s.past[n-1].lost == (bpf.NodeCredLost{}) && s.past[n-1].to.Equal(at.from) {
		s.past[n-1] = &credInterval{from: s.past[n-1].from, to: at.to}
		return
	}
	s.past = append(s.past, at)
	s.rows += len(at.rows)
	for (s.rows > credentialsKept || len(s.past) > credentialsKept) && len(s.past) > 1 {
		s.rows -= len(s.past[0].rows)
		s.past = slices.Delete(s.past, 0, 1)
	}
}

func (c *credRow) add(o *credRow) {
	c.count += o.count
	if o.first.Before(c.first) {
		c.first = o.first
	}
	if o.last.After(c.last) {
		c.last = o.last
	}
}

func (c *credRow) wire() *pb.NodeCredentialAccess {
	return &pb.NodeCredentialAccess{Owner: c.owner, Comm: c.comm, Source: c.source, Place: c.place, Path: c.path,
		IdentityName: c.identity, Token: c.token, HostNetwork: c.host, Count: c.count,
		FirstSeen: timestamppb.New(c.first), LastSeen: timestamppb.New(c.last)}
}

// CheckCredentialAccess refuses a request ReadCredentialAccess cannot answer.
func CheckCredentialAccess(req *pb.ReadCredentialAccessRequest) error {
	if req.Top > mostAccesses {
		return fmt.Errorf("top is %d at most", mostAccesses)
	}
	return CheckSummary(&pb.SummarizeRequest{From: req.From, To: req.To, PodUids: req.PodUids, CgroupIds: req.CgroupIds})
}

// ReadCredentialAccess has who fetched what in a window.
func (r *Recorder) ReadCredentialAccess(req *pb.ReadCredentialAccessRequest) *pb.ReadCredentialAccessResponse {
	defer r.answering()()
	r.clock.check()
	out := &pb.ReadCredentialAccessResponse{RecorderStarted: timestamppb.New(r.started), Ptop: r.opts.Build}
	s := r.credentials
	if s == nil {
		out.NotWatched, out.NotWatchedDetail = pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED, "--events leaves "+ClassCredentials+" out"
		return out
	}
	now := r.clock.now()
	spans := r.asked(req.From, req.To)(now)
	s.mu.Lock()
	if s.src != nil && slices.ContainsFunc(spans, func(a span) bool { return !a.to.Before(now) }) {
		s.turn(now) // with the interval that is open
	}
	past := slices.Clone(s.past)
	out.NotWatched, out.NotWatchedDetail, out.Sheds = s.absence, s.off, slices.Clone(s.sheds)
	out.RequestsNotTold, out.FilesNotTold = s.untolds.Requests, s.untolds.Opens
	s.mu.Unlock()

	sums := map[credKey]*credRow{}
	for _, at := range past {
		if !slices.ContainsFunc(spans, func(a span) bool { return at.to.After(a.from) && at.from.Before(a.to) }) {
			continue
		}
		if out.From == nil {
			out.From = timestamppb.New(at.from)
		}
		out.To = timestamppb.New(at.to)
		out.WatchedNs += uint64(at.to.Sub(at.from))
		out.LostRequests, out.LostOpens = out.LostRequests+at.lost.Requests, out.LostOpens+at.lost.Opens
		for _, row := range at.rows {
			if had := sums[row.credKey]; had != nil {
				had.add(row)
			} else {
				one := *row
				sums[row.credKey] = &one
			}
		}
	}
	var all []*credRow
	var owners []*pb.NodeEvent // a cgroup that is gone is known by its rows alone
	for _, row := range sums {
		all = append(all, row)
		owners = append(owners, &pb.NodeEvent{Owner: row.owner})
	}
	if len(req.PodUids)+len(req.CgroupIds) > 0 {
		named := r.named(&pb.SummarizeRequest{PodUids: req.PodUids, CgroupIds: req.CgroupIds}, owners)
		all = slices.DeleteFunc(all, func(c *credRow) bool {
			return !slices.ContainsFunc(named, func(n *workload) bool { return n.matches(c.owner) })
		})
	}
	slices.SortFunc(all, func(a, b *credRow) int {
		return cmp.Or(b.last.Compare(a.last), b.first.Compare(a.first), cmp.Compare(a.cgroup, b.cgroup), strings.Compare(a.place, b.place), cmp.Compare(a.path, b.path), strings.Compare(a.comm, b.comm))
	})
	top := cmp.Or(int(req.Top), defaultAccesses)
	for i, row := range all {
		if i >= top {
			out.Omitted = uint32(len(all) - top)
			break
		}
		out.Accesses = append(out.Accesses, row.wire())
	}
	return outward(r.clock, out)
}
