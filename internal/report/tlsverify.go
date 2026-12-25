package report

import (
	"cmp"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── What TLS clients verify (#215) ─────────────────────────────────────────

// tlsVerifyAgg differences the cumulative TlsVerification readings.
type tlsVerifyAgg struct {
	span   span
	last   *pb.TlsVerification
	totals [3]mono
	rows   map[string]*tlsVerifyRowAgg
}

type tlsVerifyRowAgg struct {
	row                  *pb.TlsVerificationRow
	count, asked, copies mono
	sites                map[string]*tlsVerifySiteAgg
}

type tlsVerifySiteAgg struct {
	site  *pb.TlsVerificationSite
	count mono
}

func tlsVerifyRowKey(r *pb.TlsVerificationRow) string {
	return fmt.Sprintf("%t|%d|%t|%s|%s", r.GetChecked(), r.GetLibrary(), r.GetCustomCheck(), r.GetRemote(), r.GetSni())
}

// tlsVerifySiteKey is a site by the frame that names it, or by its whole stack.
func tlsVerifySiteKey(s *pb.TlsVerificationSite) string {
	at := func(f *pb.StackFrame) string {
		return fmt.Sprintf("%s+%d|%s|%s:%d;", f.GetModule(), f.GetOffset(), f.GetFunc(), f.GetFile(), f.GetLine())
	}
	if s.GetCallSite() != nil {
		return at(s.GetCallSite())
	}
	k := ""
	for _, f := range s.GetStack() {
		k += at(f)
	}
	return k
}

func (a *tlsVerifyAgg) add(ts int64, v *pb.TlsVerification) {
	base := a.span.add(ts)
	a.last = v
	if a.rows == nil {
		a.rows = map[string]*tlsVerifyRowAgg{}
	}
	for i, n := range [...]uint64{v.GetHandshakes(), v.GetNotRead(), v.GetUntracked()} {
		a.totals[i].see(n, base)
	}
	for _, r := range v.GetRows() {
		k := tlsVerifyRowKey(r)
		x := a.rows[k]
		if x == nil {
			x = &tlsVerifyRowAgg{sites: map[string]*tlsVerifySiteAgg{}}
			a.rows[k] = x
		}
		x.row = r
		x.count.see(r.GetCount(), base)
		x.asked.see(r.GetResultRead(), base)
		x.copies.see(r.GetStackCopies(), base)
		for _, s := range r.GetSites() {
			k := tlsVerifySiteKey(s)
			if x.sites[k] == nil {
				x.sites[k] = &tlsVerifySiteAgg{site: s}
			}
			x.sites[k].count.see(s.GetCount(), base)
		}
	}
}

func (a *tlsVerifyAgg) report(n int) *pb.TlsVerificationReport {
	if a.span.n == 0 {
		return nil
	}
	v := &pb.TlsVerification{Openssl: a.last.GetOpenssl(), Go: a.last.GetGo(), Pending: a.last.GetPending(),
		Handshakes: a.totals[0].delta(), NotRead: a.totals[1].delta(), Untracked: a.totals[2].delta()}
	r := &pb.TlsVerificationReport{Readings: a.span.n, SpanMs: a.span.ms(), Verification: v}
	for _, x := range a.rows {
		c := x.count.delta()
		if c == 0 {
			continue
		}
		row := &pb.TlsVerificationRow{Count: c, Library: x.row.Library, Checked: x.row.Checked, CustomCheck: x.row.CustomCheck,
			Remote: x.row.Remote, Sni: x.row.Sni, OmittedSites: x.row.OmittedSites, StackCopies: x.copies.delta(),
			// One asked for in the window can be of a handshake before it.
			ResultRead: min(c, x.asked.delta())}
		for _, s := range x.sites {
			if c := s.count.delta(); c > 0 {
				site := proto.Clone(s.site).(*pb.TlsVerificationSite)
				site.Count = c
				row.Sites = append(row.Sites, site)
			}
		}
		slices.SortFunc(row.Sites, func(a, b *pb.TlsVerificationSite) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(tlsVerifySiteKey(a), tlsVerifySiteKey(b)))
		})
		v.Rows = append(v.Rows, row)
		if !row.Checked {
			r.Unchecked += c
			if !row.CustomCheck {
				r.UncheckedNoCustom += c - row.ResultRead
			}
		}
	}
	slices.SortFunc(v.Rows, func(a, b *pb.TlsVerificationRow) int {
		if a.Checked != b.Checked {
			if b.Checked {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(tlsVerifyRowKey(a), tlsVerifyRowKey(b)))
	})
	if len(v.Rows) > n {
		for _, x := range v.Rows[n:] {
			r.OmittedHandshakes += x.Count
		}
		r.OmittedRows = uint32(len(v.Rows) - n)
		v.Rows = v.Rows[:n]
	}
	return r
}
