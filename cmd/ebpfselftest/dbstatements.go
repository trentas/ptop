//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── dbstatements: the statements a database server runs (#213) ─────────────
//
// testdata/dbserver.c exports what each server does, under the same names, and runs
// statements of a known length. Another of it runs beside, which is not the target. The
// dbreal case has the servers themselves.

//go:embed testdata/dbserver.c
var dbServerSource []byte

// dbSecrets is what the statements have in their literals, the planted and the real.
var dbSecrets = []string{"souza", "example.com", "123.456", "oliveira", "secret"}

type dbServerProc struct {
	cmd *exec.Cmd
	in  io.Writer
	out *bufio.Reader
}

func (p *dbServerProc) say(word string) error {
	if word != "" {
		l, err := p.out.ReadString('\n')
		if err != nil || strings.TrimSpace(l) != word {
			return fmt.Errorf("the server said %q, not %s: %w", l, word, errors.Join(err))
		}
		return nil
	}
	_, err := io.WriteString(p.in, "\n")
	return err
}

func startDBServer(bin string, args ...string) (*dbServerProc, error) {
	p := &dbServerProc{cmd: exec.Command(bin, args...)}
	in, err1 := p.cmd.StdinPipe()
	out, err2 := p.cmd.StdoutPipe()
	if err := errors.Join(err1, err2, p.cmd.Start()); err != nil {
		return nil, err
	}
	p.in, p.out = in, bufio.NewReader(out)
	if err := p.say("ready"); err != nil {
		p.stop()
		return nil, err
	}
	return p, nil
}

func (p *dbServerProc) stop() { _ = p.cmd.Process.Kill(); _ = p.cmd.Wait() }

// lastStatements is the first reading taken after now.
func lastStatements(c *collector.DBEBPFCollector) (collector.DBStatements, error) {
	after := time.Now().Add(150 * time.Millisecond) // the ring is read every 50ms
	for end := time.After(5 * time.Second); ; {
		select {
		case v := <-c.Subscribe():
			if d, ok := v.(collector.DBStatements); ok && d.Timestamp.After(after) {
				return d, nil
			}
		case <-end:
			return collector.DBStatements{}, errors.New("no reading in 5s")
		}
	}
}

func dbSecretIn(v any) string {
	text := strings.ToLower(fmt.Sprintf("%+v", v))
	for _, s := range dbSecrets {
		if strings.Contains(text, s) {
			return s
		}
	}
	return ""
}

func checkDBStatements(g *grader, _ int) {
	const axis = "dbstatements"
	dir, err := os.MkdirTemp("", "ptop-selftest-dbserver-")
	if err != nil {
		g.broken(axis, "a directory", err)
		return
	}
	defer os.RemoveAll(dir)
	// As the packaged servers are built: their functions begin with an ENDBR64, which the
	// probe goes past. The old one is not, as Alpine's are not.
	landing := []string{"-fcf-protection=branch"}
	if runtime.GOARCH != "amd64" {
		landing = nil
	}
	build := func(name string, flags ...string) (string, error) {
		return buildCLinked(dir, name, dbServerSource, append([]string{"-O1", "-rdynamic", "-w"}, flags...), []string{"-lpthread"})
	}
	pg, err1 := build("postgres", append(landing, `-DVERSION="17.99"`)...)
	old, err2 := build("postgres-old", `-DVERSION="14.3"`)
	my, err3 := build("mysqld", append(landing, "-DMYSQL")...)
	none, err4 := buildCLinked(dir, "none", []byte("#include <stdio.h>\nint main(){puts(\"ready\");fflush(stdout);getchar();}"), nil, nil)
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		g.broken(axis, "compile the servers", err)
		return
	}
	// run captures one server while two do the same.
	run := func(bin string) (d collector.DBStatements, err error) {
		s, err := startDBServer(bin)
		if err != nil {
			return d, err
		}
		defer s.stop()
		other, err := startDBServer(bin)
		if err != nil {
			return d, err
		}
		defer other.stop()
		c := collector.NewDBEBPFCollector()
		if err := c.Start(s.cmd.Process.Pid); err != nil {
			return d, err
		}
		defer c.Stop()
		words := 1
		if bin == my {
			words = 2 // a connection each
		}
		for range words {
			if err := errors.Join(s.say(""), other.say("")); err != nil {
				return d, err
			}
		}
		if err := errors.Join(s.say("done"), other.say("done")); err != nil {
			return d, err
		}
		return lastStatements(c)
	}
	row := func(d collector.DBStatements, template string) collector.DBStatement {
		for _, s := range d.Statements {
			if s.Template == template || strings.HasSuffix(template, "*") && strings.HasPrefix(s.Template, strings.TrimSuffix(template, "*")) {
				return s
			}
		}
		return collector.DBStatement{}
	}
	each := func(ns, n uint64) time.Duration { return time.Duration(ns / max(n, 1)) }
	wait := func(s collector.DBStatement, name string, server bool) collector.DBStatementWait {
		for _, w := range s.Waits {
			if w.Name == name && w.ByServer == server {
				return w
			}
		}
		return collector.DBStatementWait{}
	}
	common := func(what string, d collector.DBStatements, engine, version string, children bool) (simple, prepared collector.DBStatement) {
		g.check(axis, what+": the server and its version are told", d.Engine == engine && d.Version == version && d.Children == children,
			fmt.Sprintf("%s %s, children %v", engine, version, children), fmt.Sprintf("%s %s, children %v", d.Engine, d.Version, d.Children))
		simple, prepared = row(d, "select a from planted where email = ? and cpf = ?"), row(d, "select b from prepared where id = ? and name = ?")
		g.check(axis, what+": each statement once, and none of the server beside it", simple.Calls == 50 && prepared.Calls == 20 && d.Total == map[bool]int{true: 3, false: 4}[children],
			"50 and 20", fmt.Sprintf("%d and %d, %d templates: %+v", simple.Calls, prepared.Calls, d.Total, d.Statements))
		mean := each(simple.SumNs, simple.Calls)
		g.check(axis, what+": a statement of 3ms of CPU and 5ms asleep", mean >= 8*time.Millisecond && mean < 9500*time.Microsecond && simple.MaxNs >= uint64(8*time.Millisecond), "8 to 9.5ms", mean.String())
		inBuckets := uint64(0)
		for _, n := range simple.Latency[12:14] { // 4.1 to 16.4ms
			inBuckets += n
		}
		g.check(axis, what+": and in the histogram", inBuckets >= 48, "48 of 50 or more from 4.1 to 16.4ms", fmt.Sprint(inBuckets))
		waited := uint64(0)
		for _, w := range simple.Waits {
			waited += w.Ns
		}
		cpu := each(simple.WaitsSumNs-waited-simple.RunqNs, simple.WaitsKnown)
		g.check(axis, what+": the rest of its time is its CPU", simple.WaitsKnown == 50 && cpu >= 2900*time.Microsecond && cpu < 3800*time.Microsecond, "2.9 to 3.8ms of each of the 50", fmt.Sprintf("%v of %d", cpu, simple.WaitsKnown))
		mean = each(prepared.SumNs, prepared.Calls)
		sleep := wait(prepared, "sleep", false)
		g.check(axis, what+": a prepared one, and what the kernel says it waits on", mean >= 5*time.Millisecond && mean < 6500*time.Microsecond && sleep.Count == 20 && each(sleep.Ns, 20) >= 4*time.Millisecond,
			"5 to 6.5ms, 20 sleeps of 4ms", fmt.Sprintf("%v, %+v", mean, prepared.Waits))
		long := row(d, "select long_one from t where x in*")
		g.check(axis, what+": one too long to read is said to be cut", long.Calls == 2 && long.Cut && long.Template == "select long_one from t where x in …", "2, cut", fmt.Sprintf("%d, %v: %q", long.Calls, long.Cut, long.Template))
		found := dbSecretIn(d)
		g.check(axis, what+": no literal is in the reading", found == "", "none", found)
		// Not skipped_runs: the kernel counts one against every program of a tracepoint, for a
		// switch that can be anybody's.
		g.check(axis, what+": nothing is lost", d.RingLost+d.ThreadsFull+d.OverflowCalls == 0 && !d.WaitsOff, "none", fmt.Sprintf("%d, %d, %d", d.RingLost, d.ThreadsFull, d.OverflowCalls))
		return simple, prepared
	}

	d, err := run(pg)
	if err != nil {
		g.broken(axis, "PostgreSQL's", err)
	} else {
		simple, prepared := common("PostgreSQL's", d, "postgresql", "17.99", true)
		lock := wait(simple, "Lock", true)
		g.check(axis, "PostgreSQL's: a wait has the server's own name for it", lock.Count == 50 && each(lock.Ns, 50) >= 5*time.Millisecond && each(lock.Ns, 50) < 6*time.Millisecond, "50 of Lock, 5 to 6ms", fmt.Sprintf("%+v", simple.Waits))
		g.check(axis, "PostgreSQL's: the wait for the client to send is no statement's", len(prepared.Waits) == 1, "a sleep alone", fmt.Sprintf("%+v", prepared.Waits))
		g.check(axis, "PostgreSQL's: prepared and never run, and killed in the middle", d.NotRun == 6 && d.Unfinished == 1 && d.UnnamedCalls == 0, "6 and 1", fmt.Sprintf("%d and %d, %d unnamed", d.NotRun, d.Unfinished, d.UnnamedCalls))
	}

	if d, err = run(my); err != nil {
		g.broken(axis, "MySQL's", err)
	} else {
		common("MySQL's", d, "mysql", "8.0.99-planted", false)
		g.check(axis, "MySQL's: prepared before the capture, its text is unknown and its time is not", d.UnnamedCalls == 5 && each(d.UnnamedNs, 5) >= 5*time.Millisecond && row(d, "select early_one").Calls == 5,
			"5 of 5ms, and 5 of the other's", fmt.Sprintf("%d of %v, and %d", d.UnnamedCalls, each(d.UnnamedNs, d.UnnamedCalls), row(d, "select early_one").Calls))
		g.check(axis, "MySQL's: an execute that found nothing to run", d.NotRun == 2, "2", fmt.Sprint(d.NotRun))
	}

	// What it does not know, it does not probe.
	refused := func(what, bin, want string, args ...string) {
		s, err := startDBServer(bin, args...)
		if err != nil {
			g.broken(axis, what, err)
			return
		}
		defer s.stop()
		set := collector.NewSet(collector.SetConfig{PID: s.cmd.Process.Pid, DB: true, Disable: onlyDB()})
		defer set.Stop()
		st := dbStatus(set)
		g.check(axis, what+": unsupported, by its version", st.State == collector.ProbeUnsupported && strings.Contains(st.Detail, want), "unsupported, "+want, fmt.Sprintf("%s: %s", st.State, st.Detail))
	}
	refused("PostgreSQL 14", old, "PostgreSQL 14.3")
	refused("MySQL 9.1", my, "MySQL 9.1.0", "9.1.0")
	refused("MariaDB", my, "11.4.2-MariaDB", "11.4.2-MariaDB")
	refused("no database", none, bpf.ErrNoDatabase.Error())

	checkDBBudget(g, axis, pg)
}

func onlyDB() map[string]bool {
	off := map[string]bool{}
	for _, s := range collector.SubsystemNames() {
		off[s] = s != collector.SubsystemDB
	}
	return off
}

func dbStatus(s *collector.Set) collector.ProbeStatus {
	for _, st := range s.Probes() {
		if st.Name == collector.SubsystemDB {
			return st
		}
	}
	return collector.ProbeStatus{}
}

// checkDBBudget: a server that does nothing but statements of 2us is over any budget. The
// probe gives up what they wait on, says so, and then the rest.
func checkDBBudget(g *grader, axis, pg string) {
	s, err := startDBServer(pg, "busy")
	if err != nil {
		g.broken(axis, "a busy server", err)
		return
	}
	defer s.stop()
	set := collector.NewSet(collector.SetConfig{PID: s.cmd.Process.Pid, DB: true, Disable: onlyDB()})
	defer set.Stop()
	first := dbStatus(set)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus := collector.NewBus()
	changes := make(chan collector.ProbeStatus, 8)
	readings := make(chan collector.DBStatements, 64)
	h := bus.AddHandler(func(v any) {
		switch x := v.(type) {
		case collector.ProbeChange:
			changes <- x.Status
		case collector.DBStatements:
			select {
			case readings <- x:
			default:
			}
		}
	})
	defer bus.RemoveHandler(h)
	bus.Start(ctx, set.Collectors())
	var got []string
	var details []string
	for end := time.After(20 * time.Second); len(got) < 2; {
		select {
		case c := <-changes:
			got, details = append(got, string(c.State)), append(details, c.Detail)
		case <-end:
			g.broken(axis, "over its budget", fmt.Errorf("20s, and the changes were %v", got))
			return
		}
	}
	budget := fmt.Sprintf("%.0f%%", collector.DBDefaultBudgetPct)
	g.check(axis, "over its budget of "+budget+" it goes on without the waits, as partial, and then stops", first.State == collector.ProbeActive && fmt.Sprint(got) == "[partial disabled]" &&
		strings.Contains(details[0], "wait") && strings.Contains(details[1], "--overhead-budget "+budget), "active, partial, disabled", fmt.Sprintf("%s, %v: %q", first.State, got, details))
	var before, after collector.DBStatement
	for len(readings) > 0 {
		if d := <-readings; len(d.Statements) == 1 {
			if before, after = after, d.Statements[0]; !d.WaitsOff {
				before = after
			}
		}
	}
	g.check(axis, "and the calls after it have no waits, and are told apart", after.Calls > before.Calls && after.WaitsKnown > 0 && after.WaitsKnown < after.Calls && after.WaitsKnown == before.WaitsKnown,
		"fewer with waits than there are, and no more of them", fmt.Sprintf("%d of %d, and then %d of %d", before.WaitsKnown, before.Calls, after.WaitsKnown, after.Calls))
}
