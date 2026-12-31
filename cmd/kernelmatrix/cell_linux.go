//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/kernelmatrix"
	"github.com/trentas/ptop/pkg/collector"
)

// probeCase is one row of a cell: a collector, the target that gives it
// something to see, and the event it has to deliver.
type probeCase struct {
	name      string // the row; the subsystem's name, and its lane where it has two
	subsystem string
	target    string // "go", "c" or "java"
	cfg       func(*collector.SetConfig)
	seen      func(any) bool
}

// inQuota are the cases whose target runs in a cgroup with a CPU quota, where the kernel has them.
var inQuota = map[string]bool{"cpudemand": true}

var probeCases = []probeCase{
	{"cpu", collector.SubsystemCPU, "go", nil, func(v any) bool {
		s, ok := v.(collector.CpuSample)
		return ok && s.UsagePct > 0
	}},
	{"cpuprof", collector.SubsystemCPUProf, "go", nil, func(v any) bool {
		p, _ := v.(collector.CPUProfile)
		return any1(p.Sites, func(s collector.CPUSite) bool { return s.Func == "main.matrixBurn" && s.Samples > 0 })
	}},
	{"threads", collector.SubsystemThreads, "go", nil, func(v any) bool {
		t, _ := v.([]collector.ThreadInfo)
		return any1(t, func(t collector.ThreadInfo) bool { return t.CtxSwitches > 0 })
	}},
	{"offcpu", collector.SubsystemOffCPU, "go", nil, func(v any) bool {
		o, _ := v.(collector.OffCPU)
		return any1(o.Reasons, func(r collector.OffCPUReasonStat) bool {
			return r.Reason == collector.OffCPUSleep && r.Count > 0
		})
	}},
	{"waits", collector.SubsystemWaits, "go", func(c *collector.SetConfig) { c.WaitsThreshold = time.Second }, func(v any) bool {
		w, _ := v.(collector.Waits)
		return any1(w.Blocked, func(b collector.BlockedThread) bool { return b.Syscall == "futex" })
	}},
	{"memory", collector.SubsystemMemory, "go", nil, func(v any) bool {
		m, ok := v.(collector.MemStats)
		return ok && m.MapCallsKnown && m.MapCallsPerS > 0
	}},
	{"io", collector.SubsystemIO, "go", nil, func(v any) bool {
		s, _ := v.(collector.IOEBPFSnapshot)
		return any1(s.TopFiles, func(f collector.IOFileStats) bool { return strings.HasSuffix(f.Path, dataFile) && f.Writes > 0 })
	}},
	{"network", collector.SubsystemNetwork, "go", nil, func(v any) bool {
		c, _ := v.([]collector.NetConn)
		return any1(c, func(c collector.NetConn) bool { return c.RTTMeasured && c.TxBytes == 1000 && c.RxBytes == 1000 })
	}},
	{"dns", collector.SubsystemDNS, "go", nil, func(v any) bool {
		d, _ := v.(collector.DNS)
		return any1(d.Rows, func(r collector.DNSRow) bool {
			return r.Resolver == resolverIP && r.QType == "A" && r.Outcome == collector.DNSNXDomain && r.Count > 0
		})
	}},
	{"resolver (libc)", collector.SubsystemResolver, "c", nil, func(v any) bool {
		r, ok := v.(collector.Resolver)
		return ok && r.LibC && any1(r.Names, func(n collector.ResolverName) bool { return n.Name == "localhost" && n.Failed < n.Count })
	}},
	{"resolver (Go)", collector.SubsystemResolver, "go", nil, func(v any) bool {
		r, ok := v.(collector.Resolver)
		return ok && r.Go && any1(r.Names, func(n collector.ResolverName) bool { return n.Name == "localhost" })
	}},
	// Before 6.1 there are no runnable threads, and the row's detail says so.
	{"cpudemand", collector.SubsystemCPUDemand, "go", nil, func(v any) bool {
		d, _ := v.(collector.CPUDemand)
		return (d.Aligned || d.QuotaCores == 0) && d.PeakCores > 0 && (d.RunnableOff != "" ||
			d.Runnable != nil && any1(d.Runnable.Buckets, func(b collector.RunnableBucket) bool { return b.LeThreads > 0 }))
	}},
	{"drops", collector.SubsystemDrops, "go", nil, func(v any) bool {
		d, _ := v.(collector.PacketDrops)
		return any1(d.Rows, func(r collector.PacketDropRow) bool {
			return r.Role == collector.PacketDropSent && r.Reason == "no_socket" && r.Protocol == "udp" &&
				any1(r.Peers, func(p collector.PacketDropPeer) bool { return p.Port == matrixClosed })
		})
	}},
	{"dbclient", collector.SubsystemDBClient, "go", nil, func(v any) bool {
		d, _ := v.(collector.DBClients)
		return any1(d.Peers, func(p collector.DBClientPeer) bool {
			return p.Kind == collector.DBPostgreSQL && p.DetectedBy == collector.DBDetectedByProtocol && p.Exchanges > 0 && p.AnswerSumNs > 0
		})
	}},
	{"db", collector.SubsystemDB, "c", func(c *collector.SetConfig) { c.DB = true }, func(v any) bool {
		d, _ := v.(collector.DBStatements)
		return any1(d.Statements, func(s collector.DBStatement) bool {
			return s.Template == "select planted from matrix where email = ?" && s.Calls > 0 && s.SumNs >= s.Calls*uint64(5*time.Millisecond) &&
				(d.WaitsOff || any1(s.Waits, func(w collector.DBStatementWait) bool { return w.Name == "Lock" && w.ByServer }))
		})
	}},
	{"tlsmeta", collector.SubsystemTLSMeta, "go", nil, func(v any) bool {
		h, _ := v.(collector.TLSHandshakes)
		return any1(h.Rows, func(r collector.TLSHandshakeRow) bool {
			return r.Role == collector.TLSClient && r.SNI == matrixSNI && r.Version == 0x0304 && r.Group == 0x001d
		})
	}},
	{"tlsverify (OpenSSL)", collector.SubsystemTLSVerify, "c", withTLSMeta, unverified(collector.TLSLibraryOpenSSL, "begin_tls")},
	{"tlsverify (Go)", collector.SubsystemTLSVerify, "go", withTLSMeta, unverified(collector.TLSLibraryGo, "main.matrixTLS")},
	{"syscalls", collector.SubsystemSyscalls, "go", nil, func(v any) bool {
		s, _ := v.([]collector.SyscallEvent)
		return any1(s, func(s collector.SyscallEvent) bool { return s.Name == "getppid" && s.Count > 0 && s.LatencyNs > 0 })
	}},
	{"futex", collector.SubsystemFutex, "go", nil, func(v any) bool {
		l, _ := v.([]collector.LockEntry)
		return any1(l, func(l collector.LockEntry) bool { return l.Func == "main.runTarget.func2" && l.LatencyMs > 0 })
	}},
	{"security", collector.SubsystemSecurity, "go", nil, func(v any) bool {
		s, ok := v.(collector.SecurityEvent)
		return ok && s.Op == "mmap" && s.Anon
	}},
	{"lifecycle", collector.SubsystemLifecycle, "go", nil, exitOfNoop()},
	{"signals", collector.SubsystemSignals, "go", nil, func(v any) bool {
		s, ok := v.(collector.SignalEvent)
		return ok && s.Signal == "SIGURG"
	}},
	{"heap (libc)", collector.SubsystemHeap, "c", nil, func(v any) bool {
		h, ok := v.(collector.HeapStats)
		return ok && h.AllocRate > 0 && any1(h.TopCallSites, func(s collector.HeapCallSite) bool { return s.Func == "main" })
	}},
	{"heap (Go)", collector.SubsystemHeap, "go", nil, func(v any) bool {
		h, ok := v.(collector.HeapStats)
		return ok && h.AllocRate > 0 && any1(h.TopCallSites, func(s collector.HeapCallSite) bool { return strings.HasPrefix(s.Func, "main.runTarget") })
	}},
	{"gopause", collector.SubsystemGoPause, "go", nil, func(v any) bool {
		p, ok := v.(collector.GoPauses)
		return ok && p.Count > 0 && p.SumNs > 0
	}},
	{"jvmpause", collector.SubsystemJVMPause, "java", nil, func(v any) bool {
		p, ok := v.(collector.JVMPauses)
		return ok && p.Safepoints != nil && p.Safepoints.Count > 0 && p.GC != nil && p.GC.Count > 0
	}},
	{"tls", collector.SubsystemTLS, "c", func(c *collector.SetConfig) { c.TLSClassify = true }, func(v any) bool {
		c, _ := v.(collector.TLSClassification)
		return any1(c.Destinations, func(d collector.TLSDestination) bool {
			return d.Dir == "write" && len(d.Counts) == 1 && d.Counts[0].Class == collector.DataClassEmail
		})
	}},
}

// withTLSMeta runs the probe tlsverify counts beside.
func withTLSMeta(c *collector.SetConfig) { c.Disable[collector.SubsystemTLSMeta] = false }

// unverified wants a handshake that takes any certificate, and the function that
// began it.
func unverified(lib collector.TLSLibrary, site string) func(any) bool {
	return func(v any) bool {
		t, _ := v.(collector.TLSVerification)
		return any1(t.Rows, func(r collector.TLSVerifyRow) bool {
			return r.Library == lib && !r.Checked && r.Remote != "" && any1(r.Sites, func(s collector.TLSVerifySite) bool { return s.Site.Func == site })
		})
	}
}

// noopExit is what `-noop` exits with.
const noopExit = 7

// exitOfNoop wants a child followed from its exec to its exit: the exit is
// seen only if its fork named it.
func exitOfNoop() func(any) bool {
	return func(v any) bool {
		e, ok := v.(collector.ProcLifecycleEvent)
		return ok && e.Exit != nil && e.Exit.Status == noopExit
	}
}

func any1[T any](s []T, f func(T) bool) bool {
	for _, v := range s {
		if f(v) {
			return true
		}
	}
	return false
}

// targets is where the programs this binary is not were built.
type targets struct{ c, java, classes string }

// secondLook: a row that missed its event is measured again, on a new target
// and with a new attach, for this fraction of the wait. On the emulated arm64
// machines about one attach in a hundred to raw_syscalls leaves the tracepoint silent
// for every process there is, whoever attaches next, until all of them detach.
// The same filter at sched_switch still matches. It was seen on 5.10 and 6.18,
// and on no machine that is not emulated. A probe that is blind on a kernel
// misses both times.
const secondLook = 3

// runCell measures every collector on the running kernel. Each is attached
// alone, so one collector's failure is its own row and nobody else's.
func runCell(kernel string, t targets, wait time.Duration, only string) (kernelmatrix.Cell, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return kernelmatrix.Cell{}, err
	}
	cell := kernelmatrix.Cell{Kernel: kernel, Release: unix.ByteSliceToString(u.Release[:]), Arch: runtime.GOARCH}
	peer, err := echoPeer()
	if err != nil {
		return cell, fmt.Errorf("peer: %w", err)
	}
	if err := resolver(); err != nil {
		return cell, fmt.Errorf("resolver: %w", err)
	}
	add := func(row kernelmatrix.Row, t0 time.Time) {
		cell.Collectors = append(cell.Collectors, row)
		fmt.Fprintf(os.Stderr, "kernelmatrix: %-12s %-11s %-8s %-7s %5.1fs %s\n", row.Collector, row.State, row.Source, row.Event, time.Since(t0).Seconds(), row.Detail)
	}
	for _, c := range probeCases {
		if only != "" && c.name != only && c.subsystem != only {
			continue
		}
		t0 := time.Now()
		argv := []string{"/proc/self/exe", "-target", peer}
		switch c.target {
		case "c":
			argv = []string{t.c}
		case "java":
			argv = []string{t.java, "-XX:+UseSerialGC", "-Xmx64m", "-cp", t.classes, "Gc"}
		}
		row, err := runCase(c, argv, wait)
		if err == nil && row.Event == kernelmatrix.EventMissed {
			fmt.Fprintf(os.Stderr, "kernelmatrix: %s: missed, attaching again\n", c.name)
			row, err = runCase(c, argv, wait/secondLook)
		}
		if err != nil {
			return cell, fmt.Errorf("%s: %w", c.name, err)
		}
		add(row, t0)
	}
	// The two whose target is no process that is running already.
	for _, c := range []struct {
		name string
		run  func(string, time.Duration) (kernelmatrix.Row, error)
	}{{startupRow, runStartupCase}, {nodeRow, runNodeCase}} {
		if only != "" && only != c.name {
			continue
		}
		t0 := time.Now()
		row, err := c.run(peer, wait)
		if err != nil {
			return cell, fmt.Errorf("%s: %w", c.name, err)
		}
		add(row, t0)
	}
	return cell, nil
}

func runCase(c probeCase, argv []string, wait time.Duration) (kernelmatrix.Row, error) {
	row := kernelmatrix.Row{Collector: c.name, Event: kernelmatrix.EventNotRun}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return row, err
	}
	defer func() {
		_ = in.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	if l, err := bufio.NewReader(out).ReadString('\n'); err != nil || l != "ready\n" {
		return row, fmt.Errorf("the target said %q, not ready: %w", l, errors.Join(err))
	}

	if inQuota[c.name] {
		dir := "/sys/fs/cgroup/ptop-matrix-quota"
		err := errors.Join(os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+cpu"), 0), os.MkdirAll(dir, 0o755),
			os.WriteFile(dir+"/cgroup.procs", []byte(strconv.Itoa(cmd.Process.Pid)), 0))
		// The pinned kernels are built with no CFS_BANDWIDTH: no cpu.max, and no quota.
		if _, no := os.Stat(dir + "/cpu.max"); no == nil {
			err = errors.Join(err, os.WriteFile(dir+"/cpu.max", []byte("800000 100000"), 0))
		}
		if err != nil {
			return row, fmt.Errorf("a cgroup with a quota: %w", err)
		}
	}

	cfg := collector.SetConfig{PID: cmd.Process.Pid, Disable: map[string]bool{}}
	for _, s := range collector.SubsystemNames() {
		cfg.Disable[s] = s != c.subsystem
	}
	if c.cfg != nil {
		c.cfg(&cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, cfg)
	defer feed.Stop()
	for _, p := range feed.Set.Probes() {
		if p.Name == c.subsystem {
			row.State, row.Source, row.Attach = string(p.State), p.Source, p.Attach
			row.Detail = kernelmatrix.Normalize(p.Detail)
			if !p.State.Running() {
				return row, nil
			}
		}
	}
	if row.State == "" {
		return row, errors.New("the probe set does not name it")
	}
	got := make(chan struct{})
	var mu sync.Mutex
	var once sync.Once
	last := map[string]any{} // by type, for the log of a missed event
	h := feed.Bus.AddHandler(func(v any) {
		mu.Lock()
		last[fmt.Sprintf("%T", v)] = v
		mu.Unlock()
		if c.seen(v) {
			once.Do(func() { close(got) })
		}
	})
	defer feed.Bus.RemoveHandler(h)
	select {
	case <-got:
		row.Event = kernelmatrix.EventSeen
	case <-time.After(wait):
		row.Event = kernelmatrix.EventMissed
		mu.Lock()
		for t, v := range last {
			fmt.Fprintf(os.Stderr, "kernelmatrix: %s: the last %s: %.1500s\n", c.name, t, fmt.Sprintf("%+v", v))
		}
		mu.Unlock()
	}
	return row, nil
}

// echoPeer answers each connection what it sent, from this process: a peer in
// the target's own would hide a filter that is wrong (#135).
func echoPeer() (string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().String(), nil
}

// resolver answers every question on resolverIP that its name does not exist.
func resolver() error {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(resolverIP), Port: 53})
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			if n >= 12 {
				b[2], b[3] = 0x81, 0x83
				_, _ = c.WriteToUDP(b[:n], from)
			}
		}
	}()
	return nil
}

func writeCell(path string, cell kernelmatrix.Cell) error {
	b, err := json.MarshalIndent(cell, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// runInit is the VM's pid 1: the root file system is the host's, read-only, so
// what a collector reads has to be mounted, and the result goes out through a
// second share.
func runInit() {
	// Before the VM's init mounts anything, /proc is a directory of the root's
	// own file system. A mount there means a system that is already up, whatever
	// the environment says: touch nothing. (Its statfs type says nothing: 9p
	// passes on the host's.)
	var root, proc unix.Stat_t
	if unix.Stat("/", &root) != nil || unix.Stat("/proc", &proc) != nil || root.Dev != proc.Dev {
		fmt.Fprintln(os.Stderr, "kernelmatrix: init: /proc is mounted already, so this is no VM that has just booted: refusing to mount or power off")
		os.Exit(1)
	}
	_ = os.Unsetenv(initMark) // not for what it starts
	err := initCell()
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelmatrix: init:", err)
	}
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
}

func initCell() error {
	for _, m := range []struct{ src, dst, typ, data string }{
		{"proc", "/proc", "proc", ""},
		{"sysfs", "/sys", "sysfs", ""},
		{"tracefs", "/sys/kernel/tracing", "tracefs", ""},
		{"cgroup2", "/sys/fs/cgroup", "cgroup2", ""},
		{"tmpfs", "/tmp", "tmpfs", ""},
	} {
		if err := unix.Mount(m.src, m.dst, m.typ, 0, m.data); err != nil {
			return fmt.Errorf("mount %s: %w", m.dst, err)
		}
	}
	if err := os.Mkdir("/tmp/out", 0o755); err != nil {
		return err
	}
	if err := unix.Mount("out", "/tmp/out", "9p", 0, "trans=virtio,version=9p2000.L"); err != nil {
		return fmt.Errorf("mount the output share: %w", err)
	}
	if err := loopbackUp(); err != nil {
		return fmt.Errorf("lo: %w", err)
	}
	var kernel, wait, only string
	var t targets
	b, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return err
	}
	for _, f := range strings.Fields(string(b)) {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "km.kernel":
			kernel = v
		case "km.ctarget":
			t.c = v
		case "km.java":
			t.java = v
		case "km.classes":
			t.classes = v
		case "km.wait":
			wait = v
		case "km.only":
			only = v
		}
	}
	// In a process of its own, started now: cilium/ebpf's rlimit package reads
	// /proc before main runs, and keeps what it found.
	cmd := exec.Command("/proc/self/exe", "-cell", "/tmp/out/cell.json", "-kernel", kernel, "-wait", wait, "-only", only, "-setclock",
		"-ctarget", t.c, "-java", t.java, "-classes", t.classes)
	cmd.Env = append(os.Environ(), "TMPDIR=/tmp", "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	r.SetUint16(unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, r)
}
