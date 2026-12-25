package collector

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

// Whether a target's TLS clients verify the server's certificate (#215), from what
// the library was told at each handshake. Build-tag-free.

const (
	tlsVerifyRows  = 512
	tlsVerifyIDs   = 16384 // handshakes whose verdict can still be asked for
	tlsVerifySites = 4     // listed of a row
	tlsVerifyStks  = 64    // told apart of a row
	// tlsVerifyWait is how far behind a ClientHello's record the library's can be:
	// both are written by the send that carries it.
	tlsVerifyWait = 100 * time.Millisecond
)

type tlsVerifyRow struct {
	count, asked, copies uint64
	stacks               map[int32]uint64
}

// tlsVerifyAgg counts them. It is the tlsmeta aggregate's, under its lock.
type tlsVerifyAgg struct {
	rows  map[TLSVerifyKey]*tlsVerifyRow
	ids   map[uint64]*tlsVerifyRow
	order []uint64
	out   TLSVerification // the totals; no list in it
	// from is when the library's probes were all attached. A ClientHello of before
	// it can be read after it, and nobody saw its handshake begin.
	from uint64
	// stackOf is the stack a copy showed, -1 for none.
	stackOf func(copy uint64) int32
}

func newTLSVerifyAgg(stackOf func(uint64) int32) *tlsVerifyAgg {
	return &tlsVerifyAgg{rows: map[TLSVerifyKey]*tlsVerifyRow{}, ids: map[uint64]*tlsVerifyRow{}, stackOf: stackOf}
}

// hello is a ClientHello the target sent: what its library was told is due.
func (v *tlsVerifyAgg) hello(c *tlsConn) {
	if v == nil || c.last < v.from {
		return
	}
	v.out.Handshakes++
	v.out.Pending++
	c.verifyDue, c.helloAt = true, c.last
	v.join(c)
}

// join counts a handshake once both its ClientHello and its library's setting are
// here.
func (v *tlsVerifyAgg) join(c *tlsConn) {
	if v == nil || !c.verifyDue || c.verify.ID == 0 {
		return
	}
	c.verifyDue = false
	v.out.Pending--
	if !v.count(c.verify, c.key.Remote, c.key.SNI) {
		v.out.Untracked++
	}
}

func (v *tlsVerifyAgg) count(i bpf.TLSVerifyInfo, remote, sni string) bool {
	k := TLSVerifyKey{Library: TLSLibrary(i.Lib), Checked: i.Checks, CustomCheck: i.Custom, Remote: remote, SNI: sni}
	r := v.rows[k]
	if r == nil {
		if len(v.rows) >= tlsVerifyRows {
			return false
		}
		r = &tlsVerifyRow{stacks: map[int32]uint64{}}
		v.rows[k] = r
	}
	r.count++
	if len(v.order) >= tlsVerifyIDs {
		delete(v.ids, v.order[0])
		v.order = v.order[1:]
	}
	v.ids[i.ID] = r
	v.order = append(v.order, i.ID)
	if i.Copy != 0 && v.stackOf != nil {
		if s := v.stackOf(i.Copy); s >= 0 {
			if _, ok := r.stacks[s]; ok || len(r.stacks) < tlsVerifyStks {
				r.stacks[s]++
				r.copies++
			}
		}
	}
	return true
}

// result is the program asking for a handshake's verdict.
func (v *tlsVerifyAgg) result(id uint64) {
	if r := v.ids[id]; r != nil {
		r.asked++
	}
}

// overdue gives up on a setting nobody read.
func (v *tlsVerifyAgg) overdue(c *tlsConn, now uint64) {
	if v == nil || !c.verifyDue || now < c.helloAt+uint64(tlsVerifyWait) {
		return
	}
	c.verifyDue = false
	v.out.Pending--
	v.out.NotRead++
}

func (v *tlsVerifyAgg) snapshot(site func(int32) TLSVerifySite) TLSVerification {
	out := v.out
	for k, r := range v.rows {
		row := TLSVerifyRow{TLSVerifyKey: k, Count: r.count, ResultRead: r.asked, Copies: r.copies}
		// Two stacks can be one line of the program's.
		at := map[string]int{}
		stacks := make([]int32, 0, len(r.stacks))
		for s := range r.stacks {
			stacks = append(stacks, s)
		}
		slices.SortFunc(stacks, func(a, b int32) int {
			return cmp.Or(cmp.Compare(r.stacks[b], r.stacks[a]), cmp.Compare(a, b))
		})
		for _, s := range stacks {
			x := site(s)
			key := fmt.Sprint(x.Site.Module, x.Site.Offset, x.Site.Func, x.Site.File, x.Site.Line)
			if i, ok := at[key]; ok {
				row.Sites[i].Count += r.stacks[s]
				continue
			}
			x.Count = r.stacks[s]
			at[key] = len(row.Sites)
			row.Sites = append(row.Sites, x)
		}
		slices.SortStableFunc(row.Sites, func(a, b TLSVerifySite) int { return cmp.Compare(b.Count, a.Count) })
		if len(row.Sites) > tlsVerifySites {
			row.OmittedSites = len(row.Sites) - tlsVerifySites
			row.Sites = row.Sites[:tlsVerifySites]
		}
		out.Rows = append(out.Rows, row)
	}
	// What verifies nothing first: a cut list keeps it.
	slices.SortFunc(out.Rows, func(a, b TLSVerifyRow) int {
		if a.Checked != b.Checked {
			if b.Checked {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(fmt.Sprint(a.TLSVerifyKey), fmt.Sprint(b.TLSVerifyKey)))
	})
	return out
}

// pickTLSSite is the frame that began a handshake: the first outside the TLS
// library, libc, and in a Go program the standard library's own. ok is false where
// there is none: net/http dials on a goroutine of its own.
func pickTLSSite(frames []symbol.Frame) (symbol.Frame, bool) {
	for _, f := range frames {
		if (f.Func != "" || f.Module != "") && !isTLSInfra(f) {
			return f, true
		}
	}
	return symbol.Frame{}, false
}

func isTLSInfra(f symbol.Frame) bool {
	mod := path.Base(f.Module)
	for _, p := range []string{"libssl.", "libssl-", "libcrypto.", "libcrypto-", "libc.", "libc-", "ld-", "libpthread"} {
		if strings.HasPrefix(mod, p) {
			return true
		}
	}
	for _, p := range []string{"runtime.", "internal/", "crypto/", "net.", "net/", "context.", "sync.", "golang.org/x/net/http2."} {
		if strings.HasPrefix(f.Func, p) {
			return true
		}
	}
	return false
}
