package collector

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/trentas/ptop/internal/bpf"
)

const us = uint64(1000)

func dbText(tid, seq uint32, text string) *bpf.DBRecord {
	return &bpf.DBRecord{Kind: bpf.DBRecordText, TGID: 1, TID: tid, Seq: seq, Text: []byte(text), TextRead: true}
}

func dbEnd(tid, seq uint32, stmt, ns uint64, waits ...bpf.DBWait) *bpf.DBRecord {
	return &bpf.DBRecord{Kind: bpf.DBRecordEnd, TGID: 1, TID: tid, Seq: seq, Stmt: stmt, StartNs: 5000, EndNs: 5000 + ns, Waits: waits}
}

func TestDBStatementAgg(t *testing.T) {
	a := newDBStatementAgg(bpf.DBEnginePostgreSQL, syscallTable("amd64"))
	kernel := func(nr uint32) bpf.DBWaitKey { return bpf.DBWaitKey(bpf.OffCPUClassified) | bpf.DBWaitKey(nr) }
	add := func(rs ...*bpf.DBRecord) {
		for _, r := range rs {
			a.add(r)
		}
	}
	add(
		dbText(7, 1, "SELECT a FROM t WHERE email = 'ana@example.com' AND cpf = '123.456.789-09'"),
		dbText(8, 1, "select b from u"),
		// 100us, of which 40 for the client to send, which is no part of it, 20 in a lock
		// and 10 in each of two calls that are one reason: nanosleep and clock_nanosleep.
		dbEnd(7, 1, 0, 100*us, bpf.DBWait{Key: 0x0600, Count: 1, Ns: 40 * us}, bpf.DBWait{Key: 0x0300, Count: 2, Ns: 20 * us},
			bpf.DBWait{Key: kernel(35), Count: 1, Ns: 10 * us}, bpf.DBWait{Key: kernel(230), Count: 1, Ns: 10 * us}),
		dbText(7, 2, "select a from t where email='bia@example.com' and cpf='987.654.321-00'"), // the same template
		dbEnd(7, 2, 0, 10*us),
		dbEnd(8, 1, 0, 3*us),
		dbEnd(8, 2, 0, 9*us), // its text was lost: not the text before it
		dbEnd(9, 1, 0, 9*us), // nor was there one
	)
	d := a.snapshot(1)
	if d.Total != 2 || len(d.Statements) != 1 || d.OmittedCalls != 1 || d.OmittedNs != 3*us || d.UnnamedCalls != 2 || d.UnnamedNs != 18*us || d.WaitsOff {
		t.Fatalf("%+v", d)
	}
	s := d.Statements[0]
	if s.Template != "select a from t where email = ? and cpf = ?" || s.Calls != 2 || s.SumNs != 70*us || s.MaxNs != 60*us || s.Latency[5] != 1 || s.Latency[3] != 1 || s.WaitsKnown != 2 || s.WaitsSumNs != 70*us {
		t.Errorf("%+v", s)
	}
	if want := []DBStatementWait{{"Lock", true, 2, 20 * us}, {"sleep", false, 2, 20 * us}}; !reflect.DeepEqual(s.Waits, want) {
		t.Errorf("waits %+v, want %+v", s.Waits, want)
	}
	if text := fmt.Sprintf("%+v", a.snapshot(9)); strings.Contains(text, "example.com") || strings.Contains(text, "456") || strings.Contains(text, "654") {
		t.Errorf("a literal in %s", text)
	}

	// From when the waits are off, a call has none known, and is counted.
	a.waitsOff = 5000 + 20*us
	add(dbText(7, 3, "select a from t where email='' and cpf=''"), dbEnd(7, 3, 0, 20*us))
	if s := a.snapshot(1).Statements[0]; s.Calls != 3 || s.WaitsKnown != 2 || s.WaitsSumNs != 70*us {
		t.Errorf("after the waits are off: %+v", s)
	}
}

func TestDBStatementAggPrepared(t *testing.T) {
	a := newDBStatementAgg(bpf.DBEngineMySQL, nil)
	prepared := func(stmt uint64, text string) *bpf.DBRecord {
		return &bpf.DBRecord{Kind: bpf.DBRecordPrepared, TGID: 1, TID: 7, Stmt: stmt, Text: []byte(text), TextRead: text != ""}
	}
	a.add(prepared(0x10, "select 1"))
	a.add(dbEnd(7, 1, 0x10, us))
	a.add(prepared(0x10, "delete from t")) // the address again, for another
	a.add(dbEnd(8, 1, 0x10, us))
	a.add(prepared(0x10, "")) // and one whose text could not be read
	a.add(dbEnd(7, 2, 0x10, us))
	a.add(dbEnd(7, 3, 0x20, us)) // from before the capture
	a.add(prepared(0x30, "select never_run"))
	d := a.snapshot(9)
	got := map[string]uint64{}
	for _, s := range d.Statements {
		got[s.Template] = s.Calls
	}
	if want := map[string]uint64{"select ?": 1, "delete from t": 1}; !reflect.DeepEqual(got, want) || d.UnnamedCalls != 2 {
		t.Errorf("%v and %d unnamed, want %v and 2", got, d.UnnamedCalls, want)
	}
}

// A template with no room is counted apart, and one already known goes on.
func TestDBStatementAggOverflow(t *testing.T) {
	a := newDBStatementAgg(bpf.DBEnginePostgreSQL, nil)
	run := func(seq uint32, text string) { a.add(dbText(7, seq, text)); a.add(dbEnd(7, seq, 0, us)) }
	for i := range dbTemplatesMax {
		run(uint32(i+1), fmt.Sprintf("select c from table_%c%c%c", 'a'+i%26, 'a'+i/26%26, 'a'+i/676))
	}
	run(dbTemplatesMax+1, "select one_more")
	run(dbTemplatesMax+2, "select c from table_aaa")
	d := a.snapshot(1)
	if d.Total != dbTemplatesMax || d.OverflowCalls != 1 || d.Statements[0].Calls != 2 {
		t.Errorf("%d templates, %d over, %+v", d.Total, d.OverflowCalls, d.Statements)
	}
}

func TestParseEnable(t *testing.T) {
	for spec, want := range map[string]struct{ db, ok bool }{"": {false, true}, "db": {true, true}, "cpu": {false, false}, "db,cpu": {false, false}, "nothing": {false, false}} {
		if db, err := ParseEnable(spec); (err == nil) != want.ok || err == nil && db != want.db {
			t.Errorf("--enable %q: %v, %v", spec, db, err)
		}
	}
}
