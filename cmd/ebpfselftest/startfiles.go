//go:build linux && ebpf

package main

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/startfiles.c
var startFilesSource []byte

// ─── startfiles: the files a start turns to, by the class of their path (#243) ───
//
// A program that opens and reads so many files in each class, as a command, by both ways of
// following a tree, and as a container (nodestartup). The kubelet's volume is a directory of
// a scratch kubelet, bound where the program has it.

type startFiles struct {
	bin, vol, app string
	done          func()
}

func newStartFiles(dir string) (*startFiles, error) {
	bin, err := buildC(dir, "startfiles", startFilesSource, []string{"-O1"})
	if err != nil {
		return nil, err
	}
	f := &startFiles{bin: bin, vol: filepath.Join(dir, "ctr", "config"), app: filepath.Join(dir, "ctr", "app"), done: func() {}}
	src := filepath.Join(dir, "kubelet", "pods", configPodUID, "volumes", "kubernetes.io~empty-dir", "config")
	for _, d := range []string{f.vol, f.app, src} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	for p, n := range map[string]int{filepath.Join(src, "key"): 1000, filepath.Join(f.app, "app"): 4096} {
		if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
			return nil, err
		}
	}
	if err := unix.Mkfifo(filepath.Join(f.app, "queue"), 0o600); err != nil {
		return nil, err
	}
	if err := unix.Mount(src, f.vol, "", unix.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("bind the volume: %w", err)
	}
	f.done = func() { _ = unix.Unmount(f.vol, unix.MNT_DETACH) }
	return f, nil
}

func (f *startFiles) args() string { return f.vol + " " + f.app }

func startFilesLine(f *pb.StartupFiles) string {
	var failed []string
	for _, e := range f.GetFailed() {
		failed = append(failed, fmt.Sprintf("%d %s", e.Opens, e.Errno))
	}
	return fmt.Sprintf("%d opened, %d bytes, failed [%s]", f.GetOpens(), f.GetReadBytes(), strings.Join(failed, ", "))
}

func gradeStartFiles(g *grader, axis, label string, d *pb.Startup) {
	got := map[string]*pb.StartupFiles{}
	for _, f := range d.GetFiles() {
		got[f.PathClass] = f
	}
	for class, want := range map[string]string{
		"volume":       "7 opened, 5900 bytes, failed [2 ENOENT]",
		"other":        "4 opened, 8192 bytes, failed [6 ENOENT]",
		"unclassified": "1 opened, 700 bytes, failed [3 ENOENT]",
	} {
		line := startFilesLine(got[class])
		g.check(axis, label+": files, "+class, line == want, want, line)
	}
	// The loader's are in it too.
	var notDir uint64
	for _, e := range got["system"].GetFailed() {
		if e.Errno == "ENOTDIR" {
			notDir = e.Opens
		}
	}
	g.check(axis, label+": files, system: its own, and the loader's beside them", notDir == 4 && got["system"].GetOpens() >= 1 && got["system"].GetReadBytes() >= 16 && len(got) == 4 && d.GetLost().GetFiles() == 0,
		"4 ENOTDIR, 1 opened and 16 bytes or more, 4 classes, 0 lost", fmt.Sprintf("%s, %d classes, %d lost", startFilesLine(got["system"]), len(got), d.GetLost().GetFiles()))
}

func checkStartFiles(g *grader, _ int) {
	const axis = "startfiles"
	dir, err := os.MkdirTemp("", "ptop-selftest-startfiles-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	f, err := newStartFiles(dir)
	if err != nil {
		g.broken(axis, "the program and its volume", err)
		return
	}
	defer f.done()
	for _, m := range treeMemberships {
		run, out, stderr, err := runTreeWith(m, []string{"/bin/sh", "-c", "exec " + f.bin + " " + f.args()},
			collector.SetConfig{Disable: onlySubsystems(collector.SubsystemStartup, collector.SubsystemLifecycle), StartupWindow: 10 * time.Second}, nil, nil)
		if err == nil && (out != "" || run.Report.GetStartup() == nil) {
			err = fmt.Errorf("no document, or the program said %q", out)
		}
		if err != nil {
			g.broken(axis, m.label, fmt.Errorf("%w (%s)", err, stderr))
			continue
		}
		gradeStartFiles(g, axis, m.label, run.Report.GetStartup())
	}
}
