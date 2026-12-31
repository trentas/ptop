package collector

import (
	"cmp"
	"hash/maphash"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// ─── The statements a database server runs (#213) ───────────────────────────

// DBStatements is the statements the target, a database server, ran, by template, cumulative
// since the attach. There is no literal of a statement's in it.
type DBStatements struct {
	Timestamp time.Time
	Engine    string // "postgresql", "mysql"
	Version   string
	// Children: the target is a PostgreSQL postmaster, and its children run the statements.
	Children bool
	// WaitsOff: the probe no longer sees what a statement waits on (--overhead-budget), or
	// never did. The statements of WaitsKnown have it.
	WaitsOff bool

	Statements []DBStatement // the most time first
	Total      int           // templates
	// The statements of the templates not listed, and their time.
	OmittedCalls, OmittedNs uint64
	// Those of a template there was no room for in ptop's table: in no count above.
	OverflowCalls uint64
	// Those whose text was not seen: a MySQL statement prepared before the capture, or a
	// record that was lost. In no count above.
	UnnamedCalls, UnnamedNs uint64
	// Prepared or bound and not run by then, or refused before they ran.
	NotRun uint64
	// Their server process or thread ended in the middle of them.
	Unfinished uint64
	// Records lost, statements of a thread with no room, and runs the kernel skipped.
	RingLost, ThreadsFull, SkippedRuns uint64
}

// DBStatement is one template. Its time is from the client's message that has the statement
// to the end of its answer, less what the server then waited for the client to send.
type DBStatement struct {
	Fingerprint string
	Template    string
	Cut         bool // the text went on past what is read: the fingerprint is of its start
	Calls       uint64
	SumNs       uint64
	MaxNs       uint64
	// Latency has bucket i for [2^i, 2^(i+1)) µs, 0 those under 1 too, the last all above.
	Latency [DBLatencyBuckets]uint64
	// WaitsKnown is of Calls, those whose waits were seen from start to end. The rest of
	// their time, WaitsSumNs, is on the CPU.
	WaitsKnown uint64
	WaitsSumNs uint64 // the time of those calls
	RunqNs     uint64 // preempted
	Waits      []DBStatementWait
	WaitsLost  uint64 // waits of a kind there was no room for: their time reads as CPU
}

// DBLatencyBuckets is how many a latency histogram has.
const DBLatencyBuckets = 32

// DBStatementWait is one thing the statements waited on, until their thread ran again.
type DBStatementWait struct {
	Name string
	// ByServer: Name is the server's own (PostgreSQL's class of wait event), and not the
	// kernel's (an OffCPUReason).
	ByServer bool
	Count    uint64
	Ns       uint64
}

const (
	dbListCap      = 16
	dbTemplatesMax = 5000
	dbPreparedMax  = 100_000
	dbTextsMax     = 20_000
	dbPendingMax   = 20_000
)

// pgWaitClasses is PostgreSQL's classes of wait event, as pg_stat_activity names them.
var pgWaitClasses = map[uint8]string{1: "LWLock", 3: "Lock", 4: "BufferPin", 5: "Activity", 6: "Client", 7: "Extension", 8: "IPC", 9: "Timeout", 10: "IO", 11: "InjectionPoint"}

const (
	pgClassClient = 6
	pgClientRead  = 0
	pgClientWrite = 1
)

// dbStatementAgg turns the records into DBStatements.
type dbStatementAgg struct {
	mysql bool
	table []string // the syscalls' names

	seed      maphash.Seed
	texts     map[uint64]*dbTemplate // a text that was seen, by its hash
	templates map[string]*dbTemplate
	prepared  map[dbStmtKey]*dbTemplate
	pending   map[uint32]dbPending // thread → the text of the statement it runs
	waitsOff  uint64               // since when nothing is seen of the waits, on the kernel's clock

	overflow, unnamed, unnamedNs uint64
}

type dbStmtKey struct {
	tgid uint32
	stmt uint64
}

type dbPending struct {
	seq uint32
	t   *dbTemplate
}

type dbTemplate struct {
	DBStatement
	waits map[bpf.DBWaitKey]*DBStatementWait
}

func newDBStatementAgg(engine string, table []string) *dbStatementAgg {
	return &dbStatementAgg{mysql: engine == bpf.DBEngineMySQL, table: table, seed: maphash.MakeSeed(),
		texts: map[uint64]*dbTemplate{}, templates: map[string]*dbTemplate{}, prepared: map[dbStmtKey]*dbTemplate{}, pending: map[uint32]dbPending{}}
}

// overflowed stands for a template there is no room for.
var overflowed = &dbTemplate{}

func (a *dbStatementAgg) template(text []byte, cut bool) *dbTemplate {
	h := maphash.Bytes(a.seed, text)
	if t := a.texts[h]; t != nil {
		return t
	}
	n := newSQLTemplate(text, a.mysql, cut)
	t := a.templates[n.fingerprint]
	if t == nil {
		if len(a.templates) >= dbTemplatesMax {
			return overflowed
		}
		t = &dbTemplate{DBStatement: DBStatement{Fingerprint: n.fingerprint, Template: n.text, Cut: n.cut}, waits: map[bpf.DBWaitKey]*DBStatementWait{}}
		a.templates[n.fingerprint] = t
	}
	if len(a.texts) >= dbTextsMax {
		clear(a.texts)
	}
	a.texts[h] = t
	return t
}

func (a *dbStatementAgg) add(r *bpf.DBRecord) {
	switch r.Kind {
	case bpf.DBRecordText:
		if len(a.pending) >= dbPendingMax {
			clear(a.pending) // threads that ended
		}
		delete(a.pending, r.TID)
		if r.TextRead {
			a.pending[r.TID] = dbPending{r.Seq, a.template(r.Text, r.Cut)}
		}
	case bpf.DBRecordPrepared:
		k := dbStmtKey{r.TGID, r.Stmt}
		delete(a.prepared, k) // the address was another's
		if r.TextRead && len(a.prepared) < dbPreparedMax {
			a.prepared[k] = a.template(r.Text, r.Cut)
		}
	case bpf.DBRecordEnd:
		var t *dbTemplate
		if r.Stmt != 0 {
			t = a.prepared[dbStmtKey{r.TGID, r.Stmt}]
		} else if p, ok := a.pending[r.TID]; ok && p.seq == r.Seq {
			t = p.t
		}
		a.end(r, t)
	}
}

func (a *dbStatementAgg) end(r *bpf.DBRecord, t *dbTemplate) {
	total := r.EndNs - min(r.StartNs, r.EndNs)
	idle := uint64(0) // for the client to send
	for _, w := range r.Waits {
		if class, event, ok := w.Key.Server(); ok && class == pgClassClient && event == pgClientRead {
			idle += w.Ns
		}
	}
	total -= min(idle, total)
	switch t {
	case nil:
		a.unnamed++
		a.unnamedNs += total
		return
	case overflowed:
		a.overflow++
		return
	}
	t.Calls++
	t.SumNs += total
	t.MaxNs = max(t.MaxNs, total)
	t.Latency[min(max(bits.Len64(total/1000), 1)-1, DBLatencyBuckets-1)]++
	if a.waitsOff != 0 && r.EndNs >= a.waitsOff {
		return
	}
	t.WaitsKnown++
	t.WaitsSumNs += total
	t.RunqNs += r.RunqNs
	t.WaitsLost += uint64(r.WaitsLost)
	for _, w := range r.Waits {
		name, byServer := a.waitName(w.Key)
		if name == "" {
			continue // the client's
		}
		s := t.waits[w.Key]
		if s == nil {
			s = &DBStatementWait{Name: name, ByServer: byServer}
			t.waits[w.Key] = s
		}
		s.Count += uint64(w.Count)
		s.Ns += w.Ns
	}
}

// waitName is what a wait was on, "" for one that is no part of a statement.
func (a *dbStatementAgg) waitName(k bpf.DBWaitKey) (string, bool) {
	class, event, ok := k.Server()
	if !ok {
		r, _ := classReason(k.Kernel(), a.table)
		return r.String(), false
	}
	if class == pgClassClient {
		switch event {
		case pgClientRead:
			return "", true
		case pgClientWrite:
			return "ClientWrite", true
		}
	}
	if n := pgWaitClasses[class]; n != "" {
		return n, true
	}
	return "unknown", true
}

func (a *dbStatementAgg) snapshot(most int) DBStatements {
	out := DBStatements{OverflowCalls: a.overflow, UnnamedCalls: a.unnamed, UnnamedNs: a.unnamedNs, WaitsOff: a.waitsOff != 0}
	rows := make([]*dbTemplate, 0, len(a.templates))
	for _, t := range a.templates {
		if t.Calls > 0 { // and not only prepared
			rows = append(rows, t)
		}
	}
	slices.SortFunc(rows, func(x, y *dbTemplate) int {
		return cmp.Or(cmp.Compare(y.SumNs, x.SumNs), strings.Compare(x.Fingerprint, y.Fingerprint))
	})
	out.Total = len(rows)
	cut := min(most, len(rows))
	for _, t := range rows[:cut] {
		s := t.DBStatement
		by := map[DBStatementWait]*DBStatementWait{} // several classes of the kernel's are one reason
		for _, w := range t.waits {
			k := DBStatementWait{Name: w.Name, ByServer: w.ByServer}
			if by[k] == nil {
				by[k] = &DBStatementWait{Name: w.Name, ByServer: w.ByServer}
			}
			by[k].Count += w.Count
			by[k].Ns += w.Ns
		}
		for _, w := range by {
			s.Waits = append(s.Waits, *w)
		}
		slices.SortFunc(s.Waits, func(x, y DBStatementWait) int {
			return cmp.Or(cmp.Compare(y.Ns, x.Ns), strings.Compare(x.Name, y.Name))
		})
		out.Statements = append(out.Statements, s)
	}
	for _, t := range rows[cut:] {
		out.OmittedCalls += t.Calls
		out.OmittedNs += t.SumNs
	}
	return out
}
