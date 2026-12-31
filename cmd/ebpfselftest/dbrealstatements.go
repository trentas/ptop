//go:build linux && ebpf

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// The statements of the servers themselves (#213), in the dbreal case: what each server ran
// against what its client says it asked for.

// captureStatements is what a server ran while work did.
func captureStatements(pid int, work func() error) (collector.DBStatements, error) {
	c := collector.NewDBEBPFCollector()
	if err := c.Start(pid); err != nil {
		return collector.DBStatements{}, err
	}
	defer c.Stop()
	if err := work(); err != nil {
		return collector.DBStatements{}, err
	}
	return lastStatements(c)
}

// gradeStatement: n of a statement that slept for realThink each, and took what the client
// says, which has the way there and back too.
func gradeStatement(g *grader, axis, what string, d collector.DBStatements, template, version, wait string, byServer bool, took time.Duration) {
	var s collector.DBStatement
	for _, x := range d.Statements {
		if x.Template == template {
			s = x
		}
	}
	g.check(axis, what+": each statement is one call of its template, by a server of this version", s.Calls == realStatements && strings.HasPrefix(d.Version, version),
		fmt.Sprintf("%d of %q, %s", realStatements, template, version), fmt.Sprintf("%d, %s: %+v", s.Calls, d.Version, d.Statements))
	got := time.Duration(s.SumNs)
	g.check(axis, what+": their time is what the client says, or up to 10% less", got <= took && got >= took*90/100, took.String(), got.String())
	var w collector.DBStatementWait
	for _, x := range s.Waits {
		if x.Name == wait && x.ByServer == byServer {
			w = x
		}
	}
	asleep := time.Duration(w.Ns)
	g.check(axis, what+": and what they slept is what they waited on", s.WaitsKnown == s.Calls && asleep >= realStatements*realThink && asleep <= got, fmt.Sprintf("%v of %s or more", realStatements*realThink, wait), fmt.Sprintf("%+v", s.Waits))
	found := dbSecretIn(d)
	g.check(axis, what+": no literal is in the reading", found == "" && d.RingLost == 0, "none, and nothing lost", fmt.Sprintf("%q, %d lost", found, d.RingLost))
}

func gradePostgresStatements(g *grader, axis string, pid int, dir string, tools map[string]string, port, script string) error {
	version := serverVersion(tools["postgres"], `PostgreSQL\) ([0-9.]+)`)
	for _, mode := range []string{"simple", "extended", "prepared"} {
		var took time.Duration
		d, err := captureStatements(pid, func() error {
			prefix := filepath.Join(dir, "statements-"+mode)
			out, err := inDir(asNobody(tools["pgbench"], "-n", "-M", mode, "-f", script, "-c", "1", "-t", strconv.Itoa(realStatements), "-l", "--log-prefix="+prefix,
				fmt.Sprintf("host=127.0.0.1 port=%s user=ptop dbname=postgres sslmode=disable gssencmode=disable", port)), dir)
			if err != nil {
				return fmt.Errorf("pgbench: %w: %s", err, lastLines(out, 5))
			}
			logs, _ := filepath.Glob(prefix + "*")
			if len(logs) != 1 {
				return fmt.Errorf("pgbench wrote %d logs", len(logs))
			}
			var n int
			if took, n, err = pgbenchLog(logs[0]); err == nil && n != realStatements {
				err = fmt.Errorf("pgbench's log has %d statements", n)
			}
			return err
		})
		if err != nil {
			return err
		}
		// PgSleep is a wait event of the class Timeout.
		gradeStatement(g, axis, "PostgreSQL's statements, "+mode, d, "select pg_sleep (?), ?, ?;", version, "Timeout", true, took)
	}
	return nil
}

func gradeMySQLStatements(g *grader, axis string, pid int, mysqld, socket string) error {
	version := serverVersion(mysqld, `Ver ([0-9.]+)`)
	c, err := dialMySQL(socket)
	if err != nil {
		return err
	}
	defer c.Close()
	early, err := c.prepare("SELECT 'secret', 'early'")
	if err != nil {
		return err
	}
	var text, bound time.Duration
	d, err := captureStatements(pid, func() error {
		from := time.Now()
		for i := range realStatements {
			if err := c.query(fmt.Sprintf("SELECT SLEEP(%g), 'ana.souza@example.com', %d", realThink.Seconds(), i)); err != nil {
				return err
			}
		}
		text = time.Since(from)
		id, err := c.prepare("SELECT 'Oliveira', SLEEP(?)")
		from = time.Now()
		for i := 0; i < realStatements && err == nil; i++ {
			err = c.execute(id, realThink.Seconds())
		}
		bound = time.Since(from)
		for i := 0; i < 5 && err == nil; i++ {
			err = c.execute(early)
		}
		return err
	})
	if err != nil {
		return err
	}
	// The kernel's word: SLEEP is a condition variable's wait, which is a futex.
	gradeStatement(g, axis, "MySQL's statements, as text", d, "select sleep (?), ?, ?", version, "lock", false, text)
	gradeStatement(g, axis, "MySQL's statements, prepared", d, "select ?, sleep (?)", version, "lock", false, bound)
	g.check(axis, "MySQL's statements, prepared before the capture: their text is unknown", d.UnnamedCalls == 5, "5", fmt.Sprint(d.UnnamedCalls))
	return nil
}

func inDir(c *exec.Cmd, dir string) ([]byte, error) { c.Dir = dir; return c.CombinedOutput() }

func serverVersion(bin, pattern string) string {
	out, _ := exec.Command(bin, "--version").Output()
	if m := regexp.MustCompile(pattern).FindSubmatch(out); m != nil {
		return string(m[1])
	}
	return "a version that " + bin + " does not say"
}

// mysqlConn is as much of a MySQL client as the case needs: mysqlslap prepares nothing.
type mysqlConn struct {
	net.Conn
	seq byte
}

func (c *mysqlConn) read() ([]byte, error) {
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return nil, err
	}
	c.seq = h[3] + 1
	b := make([]byte, int(h[0])|int(h[1])<<8|int(h[2])<<16)
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("an empty packet")
	}
	if b[0] == 0xff {
		return nil, fmt.Errorf("the server said %q", b[min(3, len(b)):])
	}
	return b, nil
}

func (c *mysqlConn) write(b []byte) error {
	n := len(b)
	_, err := c.Conn.Write(append([]byte{byte(n), byte(n >> 8), byte(n >> 16), c.seq}, b...))
	return err
}

func (c *mysqlConn) command(b []byte) ([]byte, error) {
	c.seq = 0
	if err := c.write(b); err != nil {
		return nil, err
	}
	return c.read()
}

// skip reads up to the nth end of a list.
func (c *mysqlConn) skip(ends int) error {
	for ends > 0 {
		b, err := c.read()
		if err != nil {
			return err
		}
		if b[0] == 0xfe && len(b) < 9 {
			ends--
		}
	}
	return nil
}

// dialMySQL connects as root, who has no password.
func dialMySQL(socket string) (*mysqlConn, error) {
	nc, err := net.Dial("unix", socket)
	if err != nil {
		return nil, err
	}
	c := &mysqlConn{Conn: nc}
	_ = nc.SetDeadline(time.Now().Add(40 * time.Second))
	if _, err = c.read(); err == nil {
		b := binary.LittleEndian.AppendUint32(nil, 0x200|0x8000|0x80000) // 4.1's protocol, and a plugin's authentication
		b = append(binary.LittleEndian.AppendUint32(b, 1<<24), 45)
		b = append(append(append(b, make([]byte, 23)...), "root\x00\x00"...), "caching_sha2_password\x00"...)
		err = c.write(b)
	}
	for err == nil {
		var b []byte
		if b, err = c.read(); err == nil && b[0] == 0 {
			return c, nil
		}
		if err == nil && b[0] == 0xfe { // another plugin, and still no password
			err = c.write(nil)
		}
	}
	nc.Close()
	return nil, err
}

func (c *mysqlConn) results(b []byte, err error) error {
	if err != nil || b[0] == 0 {
		return err
	}
	return c.skip(2) // the columns, the rows
}

func (c *mysqlConn) query(q string) error { return c.results(c.command(append([]byte{3}, q...))) }

func (c *mysqlConn) prepare(q string) (uint32, error) {
	b, err := c.command(append([]byte{22}, q...))
	if err != nil || len(b) < 9 {
		return 0, errors.Join(err, errors.New("no statement"))
	}
	lists := 0
	if binary.LittleEndian.Uint16(b[5:]) > 0 {
		lists++
	}
	if binary.LittleEndian.Uint16(b[7:]) > 0 {
		lists++
	}
	return binary.LittleEndian.Uint32(b[1:]), c.skip(lists)
}

func (c *mysqlConn) execute(id uint32, args ...float64) error {
	b := binary.LittleEndian.AppendUint32([]byte{23}, id)
	b = append(b, 0, 1, 0, 0, 0)
	if len(args) > 0 {
		b = append(b, make([]byte, (len(args)+7)/8)...)
		b = append(b, 1)
		for range args {
			b = append(b, 5, 0) // DOUBLE
		}
		for _, a := range args {
			b = binary.LittleEndian.AppendUint64(b, math.Float64bits(a))
		}
	}
	return c.results(c.command(b))
}
