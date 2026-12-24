//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"debug/elf"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/modules.c
var modulesSource []byte

// modulesTarget is testdata/modules.c, running.
type modulesTarget struct {
	cmd *exec.Cmd
	in  io.Writer
	out *bufio.Reader
}

func startModulesTarget(bin string, args ...string) (*modulesTarget, error) {
	t := &modulesTarget{cmd: exec.Command(bin, args...)}
	t.cmd.Stderr = os.Stderr
	in, err := t.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := t.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	t.in, t.out = in, bufio.NewReader(out)
	if err := t.cmd.Start(); err != nil {
		return nil, err
	}
	if line, err := t.out.ReadString('\n'); line != "ready\n" {
		t.stop()
		return nil, fmt.Errorf("the program said %q: %v", line, err)
	}
	return t, nil
}

func (t *modulesTarget) stop() { _ = t.cmd.Process.Kill(); _ = t.cmd.Wait() }

// do runs one command and returns the program's own clock on either side.
func (t *modulesTarget) do(command string) (from, to time.Time, err error) {
	if _, err = fmt.Fprintln(t.in, command); err != nil {
		return
	}
	line, err := t.out.ReadString('\n')
	if err != nil {
		return
	}
	var a, b int64
	if _, err = fmt.Sscanf(line, "%d %d", &a, &b); err != nil {
		err = fmt.Errorf("%s: %s", command, strings.TrimSpace(line))
	}
	return time.Unix(0, a), time.Unix(0, b), err
}

// sectionBuildID is a file's build-id as debug/elf reads it, by section, where
// ptop goes by the program headers in the target's memory.
func sectionBuildID(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := f.Section(".note.gnu.build-id")
	if s == nil {
		return "", nil
	}
	b, err := s.Data()
	if err != nil || len(b) < 16 {
		return "", fmt.Errorf("%s: build-id note: %d bytes, %v", path, len(b), err)
	}
	return hex.EncodeToString(b[16:]), nil
}

func plantDpkg(varlib, version string, files map[string]string) error {
	dir := filepath.Join(varlib, "dpkg", "info")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var status strings.Builder
	for pkg, file := range files {
		fmt.Fprintf(&status, "Package: %s\nStatus: install ok installed\nArchitecture: all\nVersion: %s\n\n", pkg, version)
		if err := os.WriteFile(filepath.Join(dir, pkg+".list"), []byte(file+"\n"), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(varlib, "dpkg", "status"), []byte(status.String()), 0o644)
}

// capture runs a --for window on pid with the named probes, and act inside it.
func captureModules(pid int, window time.Duration, cfg collector.SetConfig, act func() error) (*pb.CaptureReport, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg.PID = pid
	feed := collector.StartFeed(ctx, cfg)
	defer feed.Stop()
	started := make(chan struct{})
	res := make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, serve.TargetPID(pid), feed, nil, serve.CaptureOptions{For: window, Started: started})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		return x.r, x.err
	}
	var acted error
	if act != nil {
		acted = act()
	}
	x := <-res
	return x.r, errors.Join(x.err, acted)
}

func module(r *pb.CaptureReport, path string) *pb.LoadedModule {
	for _, m := range r.GetModules().GetModules() {
		if m.GetPath() == path {
			return m
		}
	}
	return nil
}

func describePackage(p *pb.ModulePackage) string {
	if p == nil {
		return "no package"
	}
	return fmt.Sprintf("%s %s %s", strings.ToLower(strings.TrimPrefix(p.GetType().String(), "PACKAGE_TYPE_")), p.GetName(), p.GetVersion())
}

func describeModule(m *pb.LoadedModule) string {
	if m == nil {
		return "not listed"
	}
	id := "unknown"
	if m.BuildId != nil {
		id = fmt.Sprintf("%.12q", m.GetBuildId())
	}
	return fmt.Sprintf("build-id %s, deleted %v, at attach %v, %s", id, m.GetDeleted(), m.GetAtAttach(), describePackage(m.GetPackage()))
}

// checkModules grades the inventory of mapped files against files it built
// itself: each build-id is the one debug/elf reads from the file before the
// program starts.
func checkModules(g *grader, _ int) {
	const axis = "modules"
	dir, err := os.MkdirTemp("", "ptop-selftest-modules-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildCLinked(dir, "modules", modulesSource, []string{"-O1"}, []string{"-lssl", "-lcrypto", "-ldl"})
	if err != nil {
		g.broken(axis, "build the program linked with libssl (libssl-dev?)", err)
		return
	}
	at := func(name string) string { return filepath.Join(dir, name) }
	ids := map[string]string{}
	for i, l := range []struct {
		name  string
		flags []string
	}{
		{"earlier.so", nil}, {"earlier2.so", nil}, {"old.so", nil}, {"new.so", nil}, {"plug.so", nil}, {"late.so", nil},
		{"stripped.so", []string{"-s"}}, {"noid.so", []string{"-Wl,--build-id=none"}},
	} {
		flags := []string{"-shared", "-fPIC", "-Wl,--build-id=sha1"}
		_, err := buildC(dir, l.name, fmt.Appendf(nil, "int planted_%d(void) { return %d; }\n", i, i), append(flags, l.flags...))
		if err == nil {
			ids[l.name], err = sectionBuildID(at(l.name))
		}
		if err != nil {
			g.broken(axis, "build "+l.name, err)
			return
		}
	}
	if ids["noid.so"] != "" || len(ids["stripped.so"]) != 40 || ids["old.so"] == ids["new.so"] {
		g.broken(axis, "the planted build-ids", fmt.Errorf("%v", ids))
		return
	}

	varlib := at("varlib")
	if err := os.Mkdir(varlib, 0o755); err != nil {
		g.broken(axis, "the planted /var/lib", err)
		return
	}
	t, err := startModulesTarget(bin, varlib, at("earlier.so"), at("old.so"), at("stripped.so"), at("noid.so"))
	if err != nil {
		g.broken(axis, "start the program", err)
		return
	}
	defer t.stop()
	pid := t.cmd.Process.Pid
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		g.broken(axis, "the program's mappings", err)
		return
	}
	var libssl string
	for _, f := range strings.Fields(string(maps)) {
		if strings.HasPrefix(filepath.Base(f), "libssl.so") {
			libssl = f
		}
	}
	sslID, err := sectionBuildID(libssl)
	if err != nil || sslID == "" {
		g.broken(axis, "libssl's build-id", fmt.Errorf("%q %q: %v", libssl, sslID, err))
		return
	}
	// earlier.so is replaced before ptop looks: the database already lists its
	// replacement.
	owned := map[string]string{"planted-ssl": libssl, "planted-old": at("old.so"), "planted-earlier": at("earlier.so")}
	if err := errors.Join(plantDpkg(varlib, "1.0", owned), os.Rename(at("earlier2.so"), at("earlier.so"))); err != nil {
		g.broken(axis, "the planted package database", err)
		return
	}

	var loaded, unloaded, late [2]time.Time
	r, err := captureModules(pid, 5*time.Second, collector.SetConfig{
		Disable: onlySubsystems(collector.SubsystemModules, collector.SubsystemSecurity),
	}, func() (err error) {
		if loaded[0], loaded[1], err = t.do("l " + at("plug.so")); err != nil {
			return err
		}
		// Past the reading the call asked for.
		time.Sleep(1500 * time.Millisecond)
		if unloaded[0], unloaded[1], err = t.do("u"); err != nil {
			return err
		}
		if err := errors.Join(plantDpkg(varlib, "2.0", owned), os.Rename(at("new.so"), at("old.so"))); err != nil {
			return err
		}
		late[0], late[1], err = t.do("l " + at("late.so"))
		return err
	})
	if err != nil {
		g.broken(axis, "the capture", err)
		return
	}

	m := module(r, libssl)
	g.check(axis, "libssl, linked and never called, with its build-id and package",
		m.GetBuildId() == sslID && m.GetAtAttach() && !m.GetDeleted() && describePackage(m.GetPackage()) == "deb planted-ssl 1.0",
		fmt.Sprintf("build-id %.12q, at attach, deb planted-ssl 1.0", sslID), describeModule(m))
	m = module(r, at("stripped.so"))
	g.check(axis, "a stripped library carries its build-id, and no package lists it",
		m.GetBuildId() == ids["stripped.so"] && m.GetPackage() == nil,
		fmt.Sprintf("build-id %.12q, no package", ids["stripped.so"]), describeModule(m))
	m = module(r, at("noid.so"))
	g.check(axis, "a library built without a build-id says it has none", m != nil && m.BuildId != nil && m.GetBuildId() == "",
		`build-id ""`, describeModule(m))
	m = module(r, at("old.so"))
	g.check(axis, "a library replaced mid-window: deleted, with the build-id and package of what still runs",
		m.GetDeleted() && m.GetBuildId() == ids["old.so"] && describePackage(m.GetPackage()) == "deb planted-old 1.0",
		fmt.Sprintf("build-id %.12q, deleted, deb planted-old 1.0", ids["old.so"]), describeModule(m))
	m = module(r, at("earlier.so"))
	g.check(axis, "one replaced before ptop looked: deleted, its own build-id, and no package: the database lists its replacement",
		m.GetDeleted() && m.GetBuildId() == ids["earlier.so"] && m.GetPackage() == nil,
		fmt.Sprintf("build-id %.12q, deleted, no package", ids["earlier.so"]), describeModule(m))

	// The security probe stamps a call when its record is read.
	const slack = 100 * time.Millisecond
	for _, x := range []struct {
		name string
		call [2]time.Time
	}{{"plug.so", loaded}, {"late.so", late}} {
		m = module(r, at(x.name))
		when := time.Unix(0, m.GetMappedByUnixNano())
		g.check(axis, "a dlopen in the window, "+x.name+": its build-id, and the time of the call that mapped it",
			m != nil && !m.GetAtAttach() && m.GetBuildId() == ids[x.name] && m.GetMappedAfterUnixNano() == m.GetMappedByUnixNano() &&
				!when.Before(x.call[0]) && when.Before(x.call[1].Add(slack)),
			fmt.Sprintf("build-id %.12q, one instant, in the dlopen's %v", ids[x.name], x.call[1].Sub(x.call[0]).Round(time.Microsecond)),
			fmt.Sprintf("%s, %v wide, %v after the dlopen began", describeModule(m),
				time.Duration(m.GetMappedByUnixNano()-m.GetMappedAfterUnixNano()), when.Sub(x.call[0]).Round(time.Microsecond)))
	}
	m = module(r, at("plug.so"))
	gone := time.Unix(0, m.GetUnmappedByUnixNano())
	g.check(axis, "the library closed again is kept, with when it was found gone",
		m != nil && m.UnmappedByUnixNano != nil && !gone.Before(unloaded[0]) && gone.Before(late[1].Add(2*time.Second)),
		"after the dlclose, within 2s", fmt.Sprintf("%v after it, set %v", gone.Sub(unloaded[0]).Round(time.Millisecond), m != nil && m.UnmappedByUnixNano != nil))
	g.check(axis, "the inventory rides the report once, not in its handshake too", r.GetModules() != nil && r.GetTarget().GetModules() == nil,
		"in the report alone", fmt.Sprintf("report %v, handshake %v", r.GetModules() != nil, r.GetTarget().GetModules() != nil))

	checkModulesWithout(g, t, at, ids, varlib, libssl, sslID)
}

// checkModulesWithout grades what the inventory says when something is missing:
// the security probe, then the package database, then the reading itself.
func checkModulesWithout(g *grader, t *modulesTarget, at func(string) string, ids map[string]string, varlib, libssl, sslID string) {
	const axis = "modules"
	pid := t.cmd.Process.Pid
	if err := os.RemoveAll(filepath.Join(varlib, "dpkg")); err != nil {
		g.broken(axis, "remove the planted database", err)
		return
	}
	const poll = 500 * time.Millisecond
	restore := collector.ModulesPollForSelftest(poll)
	defer restore()
	var call [2]time.Time
	r, err := captureModules(pid, 3*time.Second, collector.SetConfig{NoEBPF: true, Disable: onlySubsystems(collector.SubsystemModules)},
		func() (err error) {
			call[0], call[1], err = t.do("l " + at("plug.so"))
			return err
		})
	if err != nil {
		g.broken(axis, "the capture without eBPF", err)
		return
	}
	m := module(r, at("plug.so"))
	from, to := time.Unix(0, m.GetMappedAfterUnixNano()), time.Unix(0, m.GetMappedByUnixNano())
	g.check(axis, "with no eBPF, a dlopen is found by polling: an interval that holds it",
		m.GetBuildId() == ids["plug.so"] && !from.After(call[1]) && !to.Before(call[0]) && to.Sub(from) > 0 && to.Sub(from) < 2*poll,
		fmt.Sprintf("the dlopen inside, < %v wide", 2*poll),
		fmt.Sprintf("%s, from %v to %v of it", describeModule(m), from.Sub(call[0]).Round(time.Millisecond), to.Sub(call[0]).Round(time.Millisecond)))
	m = module(r, libssl)
	g.check(axis, "with no package database, libssl keeps its build-id, has no package, and no database is claimed",
		m.GetBuildId() == sslID && m.GetPackage() == nil && len(r.GetModules().GetPackages().GetDatabases()) == 0,
		"build-id, no package, 0 databases", fmt.Sprintf("%s, %d databases", describeModule(m), len(r.GetModules().GetPackages().GetDatabases())))

	r, err = captureModules(pid, time.Second, collector.SetConfig{NoEBPF: true, Disable: onlySubsystems(collector.SubsystemFD)}, nil)
	if err != nil {
		g.broken(axis, "the capture with the probe off", err)
		return
	}
	state := "not in the probe set"
	for _, p := range r.GetTarget().GetProbes() {
		if p.GetName() == collector.SubsystemModules {
			state = p.GetState().String()
		}
	}
	g.check(axis, "with the probe off there is no list, and the handshake says why",
		r.GetModules() == nil && state == pb.ProbeState_PROBE_STATE_DISABLED.String(),
		"absent, PROBE_STATE_DISABLED", fmt.Sprintf("present %v, %s", r.GetModules() != nil, state))
}
