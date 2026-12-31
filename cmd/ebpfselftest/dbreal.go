//go:build linux && ebpf

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── dbreal: PostgreSQL and MySQL themselves (#230) ─────────────────────────
//
// The dbclient case's servers say what this repository says a database's do. These are
// the databases and their own clients, with TLS and without: what a client sends first is
// known, and the time of its statements is what the client says of them.
//
// A host without them skips it, unless $PTOP_SELFTEST_DATABASES is "required", as on CI.

const (
	realStatements = 300
	realThink      = 5 * time.Millisecond // what each statement sleeps for in the server
	realUID        = 65534                // neither server runs as root
)

// findDB is a program of a database's: PostgreSQL's are not on Debian's PATH.
func findDB(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	at, _ := filepath.Glob("/usr/lib/postgresql/*/bin/" + name)
	at = append(at, "/usr/sbin/"+name)
	for i := len(at) - 1; i >= 0; i-- {
		if _, err := os.Stat(at[i]); err == nil {
			return at[i], nil
		}
	}
	return "", fmt.Errorf("no %s", name)
}

func asNobody(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "HOME=/nonexistent") // root's cannot be read, and libpq looks there for a certificate
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: realUID, Gid: realUID}, Pdeathsig: syscall.SIGKILL}
	return c
}

func checkDBReal(g *grader, _ int) {
	const axis = "dbreal"
	tools := map[string]string{}
	need := func(names ...string) error {
		var errs error
		for _, n := range names {
			p, err := findDB(n)
			errs, tools[n] = errors.Join(errs, err), p
		}
		return errs
	}
	missing := func(what string, err error) {
		if why := strings.ReplaceAll(err.Error(), "\n", ", "); os.Getenv("PTOP_SELFTEST_DATABASES") == "required" {
			g.broken(axis, what, err)
		} else {
			g.skip(axis, what, "it is not installed: "+why)
		}
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-db-")
	if err != nil {
		g.broken(axis, "a directory", err)
		return
	}
	defer os.RemoveAll(dir)
	if err := errors.Join(os.Chmod(dir, 0o755), os.Chown(dir, realUID, realUID)); err != nil {
		g.broken(axis, "a directory", err)
		return
	}
	run := func(c *exec.Cmd) error {
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", filepath.Base(c.Path), err, lastLines(out, 5))
		}
		return nil
	}
	// up starts a server, and waits until ready is.
	up := func(c *exec.Cmd, ready *exec.Cmd) (stop func(), err error) {
		var log bytes.Buffer
		c.Dir, c.Stdout, c.Stderr = dir, &log, &log
		if err := c.Start(); err != nil {
			return nil, err
		}
		stop = func() { _ = c.Process.Kill(); _ = c.Wait() }
		for end := time.Now().Add(40 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if exec.Command(ready.Path, ready.Args[1:]...).Run() == nil {
				return stop, nil
			}
			if time.Now().After(end) {
				stop()
				return nil, fmt.Errorf("%s did not answer in 40s: %s", filepath.Base(c.Path), lastLines(log.Bytes(), 5))
			}
		}
	}

	if err := need("initdb", "postgres", "pgbench", "pg_isready"); err != nil {
		missing("PostgreSQL", err)
	} else if err := func() error {
		data, script := filepath.Join(dir, "pg"), filepath.Join(dir, "statement.sql")
		_, cert, key, err := selfSigned(dir)
		if err := errors.Join(err,
			run(asNobody(tools["initdb"], "-D", data, "-U", "ptop", "-A", "trust", "--no-sync")),
			os.Chown(cert, realUID, realUID), os.Chown(key, realUID, realUID),
			os.WriteFile(script, []byte(fmt.Sprintf("SELECT pg_sleep(%g), 'ptop-secret';\n", realThink.Seconds())), 0o644),
		); err != nil {
			return err
		}
		const port = "15432"
		server := asNobody(tools["postgres"], "-D", data, "-p", port, "-c", "listen_addresses=127.0.0.1", "-c", "unix_socket_directories=", "-c", "fsync=off",
			"-c", "ssl=on", "-c", "ssl_cert_file="+cert, "-c", "ssl_key_file="+key)
		stop, err := up(server, exec.Command(tools["pg_isready"], "-h", "127.0.0.1", "-p", port, "-U", "ptop"))
		if err != nil {
			return err
		}
		defer stop()
		for _, tls := range []string{"disable", "require"} {
			prefix := filepath.Join(dir, "log-"+tls)
			out, r, err := followDB([]string{tools["pgbench"], "-n", "-f", script, "-c", "1", "-t", strconv.Itoa(realStatements), "-l", "--log-prefix=" + prefix,
				fmt.Sprintf("host=127.0.0.1 port=%s user=ptop dbname=postgres sslmode=%s gssencmode=disable", port, tls)})
			if err != nil {
				return err
			}
			logs, _ := filepath.Glob(prefix + "*")
			if len(logs) != 1 {
				return fmt.Errorf("pgbench wrote %d logs: %s", len(logs), lastLines(out, 5))
			}
			took, n, err := pgbenchLog(logs[0])
			if err != nil || n != realStatements {
				return fmt.Errorf("pgbench's log has %d statements: %v", n, err)
			}
			gradeDB(g, axis, map[string]string{"disable": "PostgreSQL", "require": "PostgreSQL, with TLS"}[tls], collector.DBPostgreSQL, port, tls == "require", took, r)
		}
		literals := filepath.Join(dir, "literals.sql")
		if err := os.WriteFile(literals, fmt.Appendf(nil, "\\set i random(1, 1000000)\nSELECT pg_sleep(%g), 'ana.souza@example.com', :i;\n", realThink.Seconds()), 0o644); err != nil {
			return err
		}
		return gradePostgresStatements(g, axis, server.Process.Pid, dir, tools, port, literals)
	}(); err != nil {
		g.broken(axis, "PostgreSQL", err)
	}

	if err := need("mysqld", "mysqlslap", "mysqladmin"); err != nil {
		missing("MySQL", err)
	} else if err := func() error {
		// A copy: Ubuntu's AppArmor profile is of the path, and keeps mysqld to its own data.
		bin, data := filepath.Join(dir, "mysqld"), filepath.Join(dir, "my")
		b, err := os.ReadFile(tools["mysqld"])
		if err == nil {
			err = os.WriteFile(bin, b, 0o755)
		}
		common := []string{"--no-defaults", "--datadir=" + data, "--tmpdir=" + dir, "--secure-file-priv="}
		if err := errors.Join(err, run(asNobody(bin, append(common, "--initialize-insecure")...))); err != nil {
			return err
		}
		const port = "13306"
		client := []string{"--no-defaults", "-h", "127.0.0.1", "-P", port, "-u", "root"}
		// mysqlslap has a --ssl-mode, and its connections do not keep to it: the server's.
		for _, tls := range []bool{false, true} {
			args := append(common, "--port="+port, "--bind-address=127.0.0.1", "--socket="+filepath.Join(dir, "my.sock"), "--mysqlx=OFF", "--pid-file="+filepath.Join(dir, "my.pid"))
			what := "MySQL, with TLS"
			if !tls {
				args, what = append(args, "--tls-version="), "MySQL"
			}
			if err := func() error {
				server := asNobody(bin, args...)
				stop, err := up(server, exec.Command(tools["mysqladmin"], append(client, "ping")...))
				if err != nil {
					return err
				}
				defer stop()
				out, r, err := followDB(append(append([]string{tools["mysqlslap"]}, client...), "--concurrency=1", "--iterations=1", "--no-drop", "--create-schema=mysql",
					fmt.Sprintf("--number-of-queries=%d", realStatements), fmt.Sprintf("--query=SELECT SLEEP(%g), 'ptop-secret'", realThink.Seconds())))
				if err != nil {
					return err
				}
				m := regexp.MustCompile(`Average number of seconds to run all queries: ([0-9.]+)`).FindSubmatch(out)
				if m == nil || bytes.Contains(out, []byte("Error")) {
					return fmt.Errorf("mysqlslap said %s", lastLines(out, 8))
				}
				s, _ := strconv.ParseFloat(string(m[1]), 64)
				gradeDB(g, axis, what, collector.DBMySQL, port, tls, time.Duration(s*1e9), r)
				if tls {
					return nil
				}
				return gradeMySQLStatements(g, axis, server.Process.Pid, bin, filepath.Join(dir, "my.sock"))
			}(); err != nil {
				return err
			}
		}
		return nil
	}(); err != nil {
		g.broken(axis, "MySQL", err)
	}
}

func lastLines(b []byte, n int) string {
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.Join(l[max(0, len(l)-n):], " | ")
}

// pgbenchLog sums the time of each transaction, which is one statement: the third field, in µs.
func pgbenchLog(path string) (took time.Duration, n int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); n++ {
		us, err := strconv.ParseInt(strings.Fields(s.Text())[2], 10, 64)
		if err != nil {
			return 0, 0, err
		}
		took += time.Duration(us) * time.Microsecond
	}
	return took, n, nil
}

// followDB runs a client under the probe, from its first instruction to its end.
func followDB(args []string) ([]byte, collector.DBClients, error) {
	var last collector.DBClients
	c := asNobody("/bin/sh", append([]string{"-c", `read go; exec "$@"`, "sh"}, args...)...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	in, err := c.StdinPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		return nil, last, err
	}
	defer c.Process.Kill()
	col := collector.NewDBClientEBPFCollector(nil)
	if err := col.Start(c.Process.Pid); err != nil {
		return nil, last, err
	}
	defer col.Stop()
	_, _ = io.WriteString(in, "go\n")
	_ = in.Close()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	var ended time.Time
	for end := time.After(60 * time.Second); ; {
		select {
		case err := <-done:
			if err != nil {
				return nil, last, fmt.Errorf("%s: %w: %s", filepath.Base(args[0]), err, lastLines(out.Bytes(), 5))
			}
			ended = time.Now()
		case v := <-col.Subscribe():
			if last = v.(collector.DBClients); !ended.IsZero() && last.Timestamp.After(ended) {
				return out.Bytes(), last, nil
			}
		case <-end:
			return nil, last, fmt.Errorf("%s did not end in 60s", filepath.Base(args[0]))
		}
	}
}

// gradeDB: took is what the client says its statements took. What else its connections
// exchange (the setup, a statement of its own) is quick, and is in the probe's.
func gradeDB(g *grader, axis, what, kind, port string, tls bool, took time.Duration, r collector.DBClients) {
	var p collector.DBClientPeer
	for _, x := range r.Peers {
		if strconv.Itoa(int(x.Port)) == port {
			p = x
		}
	}
	g.check(axis, what+": known by what its client says first", len(r.Peers) == 1 && p.Kind == kind && p.DetectedBy == collector.DBDetectedByProtocol && p.UnprovenConnections == 0,
		"one server, "+kind+" by 1", fmt.Sprintf("%d, %s by %d, %d unproven", len(r.Peers), p.Kind, p.DetectedBy, p.UnprovenConnections))
	g.check(axis, what+": an exchange for each statement", p.Exchanges >= realStatements && p.Exchanges <= realStatements+15*p.Connections,
		fmt.Sprintf("%d, and up to 15 more a connection", realStatements), fmt.Sprintf("%d of %d connection(s)", p.Exchanges, p.Connections))
	g.check(axis, what+": TLS is seen by its setup alone", (p.Setup > 0) == tls && p.Early == 0, fmt.Sprintf("%v, none early", tls), fmt.Sprintf("%d, %d early", p.Setup, p.Early))
	// The statements are those that lasted as long as the server slept: the buckets from
	// 4.1ms up.
	slow := uint64(0)
	for _, n := range p.Answer[12:] {
		slow += n
	}
	g.check(axis, what+": the statements stand out in the histogram", slow >= realStatements && slow <= realStatements+5, fmt.Sprintf("%d to %d from 4.1ms up", realStatements, realStatements+5), fmt.Sprint(slow))
	got := time.Duration(p.AnswerSumNs + p.UnreadSumNs)
	g.check(axis, what+": their time is what the client says, within 5%", got > took*95/100 && got < took*105/100+20*time.Millisecond*time.Duration(p.Connections), took.String(), got.String())
	g.check(axis, what+": nothing asked is in a reading", !strings.Contains(fmt.Sprintf("%+v", r), "secret"), "no text", "none")
}
