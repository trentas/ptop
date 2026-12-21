//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/pkg/collector"
)

// ─── configread: what a process read of its kubelet volumes (#245) ─────────
//
// No Kubernetes: the case lays out a pod's volumes the way the kubelet does,
// under a scratch kubelet root. A ConfigMap is a directory on the disk, and a
// Secret a tmpfs mounted at its volume's path. Each is written in the atomic
// writer's layout: a timestamped payload directory, ..data linked to it, a
// link per key through ..data. configread.c binds them into a mount namespace
// of its own, the way a container sees them, and a third bind holds one key
// as a sub-path mount. It detaches the Secret's own mount there, so only the
// host's table says where that tmpfs came from.
//
// The plant opens each key a known number of times, through the key's link,
// through ..data, and through the sub-path mount, plus a file outside every
// volume. Then it replaces the ConfigMap as the kubelet does: a new payload,
// ..data renamed over, a key added and one removed. One key is opened just
// before the rename and one just after, both inside the interval the poll
// places the swap in, where only the inode can tell which payload an open
// got.

//go:embed testdata/configread.c
var configreadSource []byte

const (
	configPodUID = "5b1d0c2e-7f3a-4c8e-9d6b-1a2b3c4d5e6f"
	configTS1    = "..2026_12_20_10_00_00.000000001"
	configTS2    = "..2026_12_20_10_05_00.000000002"
)

func checkConfigRead(g *grader, _ int) {
	const axis = "configread"
	d, err := os.MkdirTemp("", "ptop-selftest-configread-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(d)
	bin, err := buildC(d, "configread", configreadSource, []string{"-O1"})
	if err != nil {
		g.broken(axis, "building configread.c", err)
		return
	}

	pod := filepath.Join(d, "kubelet", "pods", configPodUID, "volumes")
	cm := filepath.Join(pod, "kubernetes.io~configmap", "app-config")
	sec := filepath.Join(pod, "kubernetes.io~secret", "tls")
	ctr := filepath.Join(d, "ctr")
	app, tls, extra := filepath.Join(ctr, "etc", "app"), filepath.Join(ctr, "etc", "tls"), filepath.Join(ctr, "etc", "extra.conf")
	for _, p := range []string{cm, sec, app, tls} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			g.broken(axis, "the kubelet's layout", err)
			return
		}
	}
	if err := os.WriteFile(extra, nil, 0o644); err != nil {
		g.broken(axis, "the sub-path mount point", err)
		return
	}
	// strictatime: a read of a key moves its atime, so a key nobody opens
	// shows whether ptop read it.
	if err := unix.Mount("tmpfs", sec, "tmpfs", unix.MS_STRICTATIME, "size=1m"); err != nil {
		g.broken(axis, "the Secret's tmpfs", err)
		return
	}
	defer func() { _ = unix.Unmount(sec, unix.MNT_DETACH) }()

	v1 := []string{"app.conf", "other.conf", "unused.conf", "gone.conf", "extra.conf"}
	if err := atomicWrite(cm, configTS1, v1, "", nil); err != nil {
		g.broken(axis, "writing the ConfigMap", err)
		return
	}
	if err := atomicWrite(sec, configTS1, []string{"tls.crt", "tls.key"}, "", nil); err != nil {
		g.broken(axis, "writing the Secret", err)
		return
	}
	key1 := filepath.Join(sec, configTS1, "tls.key")
	key1At, err := atime(key1)
	if err != nil {
		g.broken(axis, "the Secret's key", err)
		return
	}
	notes := filepath.Join(ctr, "notes.txt")
	if err := os.WriteFile(notes, []byte("not a volume\n"), 0o644); err != nil {
		g.broken(axis, "a file outside every volume", err)
		return
	}

	t, err := startConfigTarget(bin, cm, app, sec, tls, filepath.Join(cm, configTS1, "extra.conf"), extra)
	if err != nil {
		g.broken(axis, "the target", err)
		return
	}
	defer t.stop()

	s, readings, err := configSet(t.pid, 0)
	if err != nil {
		g.broken(axis, "the io probe", err)
		return
	}
	defer s.Stop()
	// A second watch with its list cut at 2, to grade the census.
	s2, capped, err := configSet(t.pid, 2)
	if err != nil {
		g.broken(axis, "the io probe, list cut at 2", err)
		return
	}
	defer s2.Stop()
	attached := time.Now()
	first, ok := awaitConfig(readings, 4*time.Second, func(collector.ConfigReads) bool { return true })
	if !ok {
		g.broken(axis, "the first reading", errors.New("none within 4s of the attach"))
		return
	}

	cv, sv, pv := configVolume(first, app), configVolume(first, tls), configVolume(first, extra)
	g.check(axis, "the target's volumes are found in its mount table, and nothing else", len(first.Volumes) == 3,
		"3", fmt.Sprint(len(first.Volumes)))
	g.check(axis, "a ConfigMap bound from the node's disk: its kind, name and pod",
		cv != nil && cv.Kind == collector.ConfigKindConfigMap && cv.Name == "app-config" && cv.PodUID == configPodUID && !cv.SubPath,
		"configmap app-config", describeVolume(cv))
	g.check(axis, "a Secret's tmpfs, named by the host's mount table alone",
		sv != nil && sv.Kind == collector.ConfigKindSecret && sv.Name == "tls" && !sv.SubPath,
		"secret tls", describeVolume(sv))
	g.check(axis, "a key bound alone is a sub-path mount of its volume",
		pv != nil && pv.SubPath && pv.Name == "app-config" && configFile(pv, "extra.conf") != nil,
		"sub-path app-config/extra.conf", describeVolume(pv))
	if cv == nil || sv == nil || pv == nil {
		return
	}
	g.check(axis, "the watch says when it began", !cv.ObservedFrom.Before(attached.Add(-time.Second)) && !cv.ObservedFrom.After(first.Timestamp),
		"at the attach", cv.ObservedFrom.Sub(attached).Round(time.Millisecond).String()+" from it")

	plant := []struct {
		path string
		n    int
	}{
		{filepath.Join(app, "app.conf"), 3},
		{filepath.Join(app, "..data", "other.conf"), 2},
		{filepath.Join(app, "gone.conf"), 1},
		{filepath.Join(tls, "tls.crt"), 1},
		{extra, 2},
		{notes, 4},
	}
	for _, p := range plant {
		if err := t.open(p.path, p.n); err != nil {
			g.broken(axis, "the planted opens", err)
			return
		}
	}
	const inVolumes = 9
	before, _ := awaitConfig(readings, 4*time.Second, func(r collector.ConfigReads) bool { return totalOpens(r) >= inVolumes })
	g.check(axis, "every open in a volume is counted, and none outside them", totalOpens(before) == inVolumes,
		fmt.Sprint(inVolumes), fmt.Sprint(totalOpens(before)))
	cut, _ := awaitConfig(capped, 4*time.Second, func(r collector.ConfigReads) bool { return totalOpens(r) >= inVolumes })
	if c := configVolume(cut, app); c == nil {
		g.broken(axis, "the reading with its list cut at 2", errors.New("no ConfigMap volume"))
	} else {
		var listed []string
		var opens uint64
		for _, f := range c.Files {
			listed = append(listed, f.Name)
			opens += f.Opens
		}
		g.check(axis, "a list cut at 2 keeps the latest opens and counts the rest: listed + omitted = planted",
			strings.Join(listed, ",") == "gone.conf,other.conf" && c.TotalFiles == 5 && c.OmittedOpens == 3 && opens+c.OmittedOpens == 6,
			"gone.conf,other.conf of 5; 3 + 3 = 6",
			fmt.Sprintf("%s of %d; %d + %d = %d", strings.Join(listed, ","), c.TotalFiles, opens, c.OmittedOpens, opens+c.OmittedOpens))
	}
	cv, sv, pv = configVolume(before, app), configVolume(before, tls), configVolume(before, extra)
	for _, w := range []struct {
		v     *collector.ConfigVolume
		key   string
		opens uint64
		fact  collector.ConfigFact
	}{
		{cv, "app.conf", 3, collector.ConfigNoReplacementObserved},
		{cv, "other.conf", 2, collector.ConfigNoReplacementObserved},
		{cv, "gone.conf", 1, collector.ConfigNoReplacementObserved},
		{cv, "unused.conf", 0, collector.ConfigNotOpenedSince},
		{sv, "tls.crt", 1, collector.ConfigNoReplacementObserved},
		{sv, "tls.key", 0, collector.ConfigNotOpenedSince},
		{pv, "extra.conf", 2, collector.ConfigNoReplacementObserved},
	} {
		f := configFile(w.v, w.key)
		g.check(axis, fmt.Sprintf("before any replacement, %s: its opens and its fact", w.key),
			f != nil && f.Opens == w.opens && f.Fact == w.fact,
			fmt.Sprintf("%d, %s", w.opens, w.fact), describeFile(f))
	}

	// The kubelet's update: a new payload, other.conf opened just before the
	// rename and app.conf just after, then the key links and the old payload.
	// Planted mid-period, a quarter second after a poll: planted as soon as a
	// reading arrived, a poll could land between the open and the rename,
	// and the open would precede the interval it was meant to sit in.
	if _, ok := nextConfig(readings, 3*time.Second); !ok {
		g.broken(axis, "a poll before the replacement", errors.New("no reading within 3s"))
		return
	}
	time.Sleep(250 * time.Millisecond)
	v2 := []string{"app.conf", "other.conf", "unused.conf", "extra.conf", "new.conf"}
	var renamed [2]time.Time
	err = atomicWrite(cm, configTS2, v2, configTS1, func(rename func() error) error {
		if err := t.open(filepath.Join(app, "other.conf"), 1); err != nil {
			return err
		}
		renamed[0] = time.Now()
		if err := rename(); err != nil {
			return err
		}
		renamed[1] = time.Now()
		return t.open(filepath.Join(app, "app.conf"), 1)
	})
	if err != nil {
		g.broken(axis, "the planted replacement", err)
		return
	}
	after, _ := awaitConfig(readings, 4*time.Second, func(r collector.ConfigReads) bool {
		v := configVolume(r, app)
		f := configFile(v, "app.conf")
		return v != nil && v.Replacements > 0 && f != nil && f.Opens >= 4 && configFile(v, "new.conf") != nil
	})
	cv, sv, pv = configVolume(after, app), configVolume(after, tls), configVolume(after, extra)
	if cv == nil || sv == nil || pv == nil {
		g.broken(axis, "the reading after the replacement", errors.New("a volume is gone"))
		return
	}
	width := cv.ReplacedBy.Sub(cv.ReplacedAfter)
	g.check(axis, "the replacement is seen once, in an interval that holds the rename",
		cv.Replacements == 1 && !cv.ReplacedAfter.After(renamed[0]) && !cv.ReplacedBy.Before(renamed[1]) && width <= 1300*time.Millisecond,
		"1, the rename inside, ≤ 1.3s wide: one poll a second",
		fmt.Sprintf("%d, from %v to %v of the rename, %v wide", cv.Replacements,
			cv.ReplacedAfter.Sub(renamed[0]).Round(time.Millisecond), cv.ReplacedBy.Sub(renamed[1]).Round(time.Millisecond), width.Round(time.Millisecond)))
	g.check(axis, "the other volumes are not replaced", sv.Replacements == 0 && pv.Replacements == 0,
		"0, 0", fmt.Sprintf("%d, %d", sv.Replacements, pv.Replacements))

	// The two opens beside the rename are inside the swap's interval: the
	// time cannot place them, and the inode must.
	o, a := configFile(cv, "other.conf"), configFile(cv, "app.conf")
	inside := func(f *collector.ConfigFile) bool {
		return f != nil && f.LastOpen.After(cv.ReplacedAfter) && !f.LastOpen.After(cv.ReplacedBy)
	}
	rel := func(f *collector.ConfigFile) string {
		if f == nil {
			return "absent"
		}
		return f.LastOpen.Sub(renamed[0]).Round(time.Microsecond).String()
	}
	g.check(axis, "each open is stamped when it ran: other.conf before the rename, app.conf after it",
		o != nil && a != nil && o.LastOpen.Before(renamed[0]) && a.LastOpen.After(renamed[1]),
		"before, after", fmt.Sprintf("%s, %s of the rename", rel(o), rel(a)))
	g.check(axis, "the opens beside the rename land inside the swap's interval", inside(o) && inside(a),
		"both inside", fmt.Sprintf("other.conf %v at %s, app.conf %v at %s, interval %v..%v of the rename",
			inside(o), rel(o), inside(a), rel(a), cv.ReplacedAfter.Sub(renamed[0]).Round(time.Microsecond), cv.ReplacedBy.Sub(renamed[0]).Round(time.Microsecond)))
	for _, w := range []struct {
		v       *collector.ConfigVolume
		key     string
		opens   uint64
		fact    collector.ConfigFact
		removed bool
		why     string
	}{
		{cv, "app.conf", 4, collector.ConfigRereadAfterReplacement, false, "opened just after the rename: the new payload's inode"},
		{cv, "other.conf", 3, collector.ConfigNotReread, false, "opened just before it: the old payload's inode"},
		{cv, "gone.conf", 1, collector.ConfigNotReread, true, "removed by the update"},
		{cv, "unused.conf", 0, collector.ConfigNotOpenedSince, false, "never opened"},
		{cv, "new.conf", 0, collector.ConfigNotOpenedSince, false, "added by the update"},
		{sv, "tls.crt", 1, collector.ConfigNoReplacementObserved, false, "in a volume not replaced"},
		{pv, "extra.conf", 2, collector.ConfigNoReplacementObserved, false, "a sub-path mount, which no update reaches"},
	} {
		f := configFile(w.v, w.key)
		g.check(axis, fmt.Sprintf("after the replacement, %s, %s", w.key, w.why),
			f != nil && f.Opens == w.opens && f.Fact == w.fact && f.Removed == w.removed,
			fmt.Sprintf("%d, %s, removed %v", w.opens, w.fact, w.removed), describeFile(f))
	}

	// A renewed certificate: the Secret replaced, its keys not opened again.
	key1Now, err := atime(key1)
	if err != nil {
		g.broken(axis, "the Secret's key", err)
		return
	}
	if err := atomicWrite(sec, configTS2, []string{"tls.crt", "tls.key"}, configTS1, nil); err != nil {
		g.broken(axis, "the planted renewal", err)
		return
	}
	key2 := filepath.Join(sec, configTS2, "tls.key")
	key2At, err := atime(key2)
	if err != nil {
		g.broken(axis, "the renewed key", err)
		return
	}
	renewed := time.Now()
	r, _ := awaitConfig(readings, 4*time.Second, func(r collector.ConfigReads) bool {
		v := configVolume(r, tls)
		return v != nil && v.Replacements > 0 && r.Timestamp.Sub(renewed) > 1500*time.Millisecond
	})
	sv = configVolume(r, tls)
	crt, key := configFile(sv, "tls.crt"), configFile(sv, "tls.key")
	g.check(axis, "a renewed Secret: replaced once, the certificate not read again, the key never opened",
		sv != nil && sv.Replacements == 1 && crt != nil && crt.Opens == 1 && crt.Fact == collector.ConfigNotReread &&
			key != nil && key.Fact == collector.ConfigNotOpenedSince,
		"1; 1, not_reread; not_opened_since",
		fmt.Sprintf("%d; %s; %s", func() int {
			if sv == nil {
				return -1
			}
			return sv.Replacements
		}(), describeFile(crt), describeFile(key)))
	key2Now, err := atime(key2)
	if err != nil {
		g.broken(axis, "the renewed key", err)
		return
	}
	g.check(axis, "no byte of a key is read by ptop: its atime on a strictatime tmpfs does not move, either payload",
		key1Now == key1At && key2Now == key2At, "both unchanged",
		fmt.Sprintf("old %v, new %v", time.Duration(unix.TimespecToNsec(key1Now)-unix.TimespecToNsec(key1At)),
			time.Duration(unix.TimespecToNsec(key2Now)-unix.TimespecToNsec(key2At))))
	checkConfigReadHost(g, sec)
}

func atime(p string) (unix.Timespec, error) {
	var st unix.Stat_t
	err := unix.Stat(p, &st)
	return st.Atim, err
}

// configSet starts the io probe alone on pid, with its list cap, and the
// channel its kubelet volume readings arrive on.
func configSet(pid, listCap int) (*collector.Set, <-chan collector.ConfigReads, error) {
	s := collector.NewSet(collector.SetConfig{PID: pid, ListCap: listCap, Disable: onlySubsystems(collector.SubsystemIO)})
	if s.IOEBPF == nil {
		s.Stop()
		return nil, nil, fmt.Errorf("did not start on eBPF: %+v", s.Probes())
	}
	readings := make(chan collector.ConfigReads, 64)
	go func() {
		for v := range s.IOEBPF.Subscribe() {
			if r, ok := v.(collector.ConfigReads); ok {
				select {
				case readings <- r:
				default:
				}
			}
		}
	}()
	return s, readings, nil
}

// checkConfigReadHost runs a process in the host's mount namespace, where the
// Secret's tmpfs is mounted at the kubelet's path. That mount is the
// kubelet's, so the process has no volume, and a reading says so.
func checkConfigReadHost(g *grader, sec string) {
	const axis = "configread"
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		g.broken(axis, "a process in the host's mount namespace", err)
		return
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	mi, err := os.ReadFile(fmt.Sprintf("/proc/%d/mountinfo", cmd.Process.Pid))
	if err != nil || !strings.Contains(string(mi), " "+sec+" ") {
		g.broken(axis, "a process in the host's mount namespace", fmt.Errorf("its mount table does not show %s: %v", sec, err))
		return
	}
	s, readings, err := configSet(cmd.Process.Pid, 0)
	if err != nil {
		g.broken(axis, "the io probe on a host process", err)
		return
	}
	defer s.Stop()
	r, ok := awaitConfig(readings, 4*time.Second, func(collector.ConfigReads) bool { return true })
	var names []string
	for _, v := range r.Volumes {
		names = append(names, v.Kind.String()+" "+v.Name+" at "+v.MountPoint)
	}
	g.check(axis, "a host process that sees the kubelet's own mount of a Secret has no volume, and a reading says so",
		ok && len(r.Volumes) == 0, "a reading, no volume", fmt.Sprintf("reading %v, volumes %v", ok, names))
}

// atomicWrite writes keys into dir as the kubelet's atomic writer does: the
// payload into a timestamped directory, a ..data_tmp link to it renamed over
// ..data, a link per key through ..data, then the old payload and the links
// of keys it no longer has removed. around, when given, runs the rename
// itself, so the caller can act on either side of it.
func atomicWrite(dir, ts string, keys []string, old string, around func(rename func() error) error) error {
	payload := filepath.Join(dir, ts)
	if err := os.Mkdir(payload, 0o755); err != nil {
		return err
	}
	for _, k := range keys {
		if err := os.WriteFile(filepath.Join(payload, k), []byte(ts+" "+k+"\n"), 0o644); err != nil {
			return err
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(ts, tmp); err != nil {
		return err
	}
	rename := func() error { return os.Rename(tmp, filepath.Join(dir, "..data")) }
	if around == nil {
		around = func(r func() error) error { return r() }
	}
	if err := around(rename); err != nil {
		return err
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
		link := filepath.Join(dir, k)
		if _, err := os.Lstat(link); err == nil {
			continue
		}
		if err := os.Symlink(filepath.Join("..data", k), link); err != nil {
			return err
		}
	}
	if old == "" {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "..") && !want[e.Name()] {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(filepath.Join(dir, old))
}

type configTarget struct {
	cmd    *exec.Cmd
	pid    int
	in     io.WriteCloser
	out    *bufio.Reader
	reaped chan struct{}
}

// startConfigTarget runs configread.c with its binds, the Secret's own mount
// detached in its namespace.
func startConfigTarget(bin, cmSrc, cmDst, secSrc, secDst, subSrc, subDst string) (*configTarget, error) {
	cmd := exec.Command(bin, cmSrc, cmDst, secSrc, secDst, subSrc, subDst, "--detach", secSrc)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	t := &configTarget{cmd: cmd, pid: cmd.Process.Pid, in: in, out: bufio.NewReader(stdout), reaped: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(t.reaped) }()
	if err := expectLine(t.out, "ready"); err != nil {
		t.stop()
		return nil, err
	}
	return t, nil
}

func (t *configTarget) open(path string, n int) error {
	if _, err := fmt.Fprintf(t.in, "o %s %d\n", path, n); err != nil {
		return err
	}
	line, err := t.out.ReadString('\n')
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "ok" {
		return fmt.Errorf("the target could not open %s", path)
	}
	return nil
}

func (t *configTarget) stop() {
	_ = t.cmd.Process.Kill()
	<-t.reaped
	_ = t.in.Close()
}

// nextConfig is the first reading taken after the call: those already
// queued are dropped.
func nextConfig(ch <-chan collector.ConfigReads, within time.Duration) (collector.ConfigReads, bool) {
	for {
		select {
		case <-ch:
			continue
		default:
		}
		break
	}
	return awaitConfig(ch, within, func(collector.ConfigReads) bool { return true })
}

// awaitConfig reads readings until one satisfies done, or within passes; it
// returns the last one read.
func awaitConfig(ch <-chan collector.ConfigReads, within time.Duration, done func(collector.ConfigReads) bool) (collector.ConfigReads, bool) {
	var last collector.ConfigReads
	deadline := time.After(within)
	for {
		select {
		case r := <-ch:
			last = r
			if done(r) {
				return r, true
			}
		case <-deadline:
			return last, false
		}
	}
}

func configVolume(r collector.ConfigReads, point string) *collector.ConfigVolume {
	for i := range r.Volumes {
		if r.Volumes[i].MountPoint == point {
			return &r.Volumes[i]
		}
	}
	return nil
}

func configFile(v *collector.ConfigVolume, name string) *collector.ConfigFile {
	if v == nil {
		return nil
	}
	for i := range v.Files {
		if v.Files[i].Name == name {
			return &v.Files[i]
		}
	}
	return nil
}

func totalOpens(r collector.ConfigReads) uint64 {
	var n uint64
	for _, v := range r.Volumes {
		for _, f := range v.Files {
			n += f.Opens
		}
		n += v.OmittedOpens
	}
	return n
}

func describeVolume(v *collector.ConfigVolume) string {
	if v == nil {
		return "absent"
	}
	var keys []string
	for _, f := range v.Files {
		keys = append(keys, f.Name)
	}
	sub := ""
	if v.SubPath {
		sub = "sub-path "
	}
	return fmt.Sprintf("%s%s %s, pod %s, keys %v", sub, v.Kind, v.Name, v.PodUID, keys)
}

func describeFile(f *collector.ConfigFile) string {
	if f == nil {
		return "absent"
	}
	return fmt.Sprintf("%d, %s, removed %v", f.Opens, f.Fact, f.Removed)
}
