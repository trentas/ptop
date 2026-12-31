//go:build linux && ebpf

// ebpf-selftest grades ptop's eBPF axes against workloads whose answer is
// known (#155). Run as root:
//
//	sudo ./bin/ebpf-selftest            every case
//	sudo ./bin/ebpf-selftest -list      what the cases are
//	sudo ./bin/ebpf-selftest -run cpu,net
//
// It targets its own process, plants a behaviour on one axis at a time, and
// checks the VALUE the axis reports against the planted one — a counter that
// moves is not the same as a counter that is right (#108). Peers that must
// live in another process (the network axis, #135) are this binary
// re-executed. Every reading prints the axis, the claim, what was expected and
// what was measured, so a regression names the axis and the size of the miss.
//
// Exit code is 0 when every graded reading passed, 1 when any failed, 2 for a
// bad -run. CI runs it on amd64 and arm64 (ci.yml, job selftest).
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/symbol"
)

func main() {
	if spec := os.Getenv(peerEnv); spec != "" {
		runPeer(spec) // the network phase's other process; never returns
	}
	runSpec := flag.String("run", "", "comma-separated cases to run, in suite order (default: all; -list names them)")
	list := flag.Bool("list", false, "list the cases and exit")
	flag.Parse()

	cases := suite()
	if *list {
		for _, c := range cases {
			fmt.Printf("%-9s %s\n", c.name, c.what)
		}
		return
	}
	selected, err := selectCases(cases, *runSpec)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if d := bpf.GetCapStatus().Diagnose(); d != "" {
		fmt.Fprint(os.Stderr, d)
		os.Exit(1)
	}

	pid := os.Getpid()
	fmt.Printf("ptop eBPF self-test — target = self (pid %d)\n\n", pid)
	g := &grader{}
	var left []string // the cases after which the process first burned CPU
	burning := false
	for _, c := range selected {
		// Each case opens and closes its own tracers, so one axis's attach
		// failure cannot leave another reading a tracer it never set up.
		c.run(g, pid)
		if spinning() {
			if !burning {
				left = append(left, c.name)
			}
			burning = true
		} else {
			burning = false
		}
	}
	g.check("selftest", "no case leaves this process burning CPU once it is done", len(left) == 0, "none", fmt.Sprint(left))
	fmt.Printf("\n%s\n", g.summary())
	if g.failed > 0 {
		fmt.Fprintln(os.Stderr, "eBPF self-test FAILED")
		os.Exit(1)
	}
	fmt.Println("eBPF self-test PASSED")
}

// suite is every case, in the order they run.
func suite() []selfCase {
	return []selfCase{
		{"filter", "the pid and cgroup filters match this process (#94)", checkFilters},
		{"cgroupns", "the cgroup filter counts a known number of calls from inside a cgroup namespace (#193)", checkCgroupNS},
		{"pidns", "a target in a child pid namespace, named by its outer pid: syscalls exact, its CPU burn, its threads' switches (#197)", checkPidNS},
		{"cpu", "on-CPU time agrees with the kernel's own accounting, quiet and busy (#108)", checkCPUAccuracy},
		{"cpusite", "CPU samples name the function that burned them (#125)", checkCPUAttribution},
		{"cpuprof", "the published profile splits a planted 60/30/10 burn within its binomial interval (#125)", checkCPUProfile},
		{"cpukernel", "the profile declares user frames only, and counts the samples that caught the CPU in the kernel (#152)", checkCPUKernel},
		{"unwind", "stacks without frame pointers, unwound from a copy of the stack: whole chains, through libc, cut ones said to be cut, stripped ones by build-id (#221)", checkUnwind},
		{"unwindlanes", "the locks', sleeps', allocations' and mappings' stacks without frame pointers: two callers through one primitive told apart, from every event and from a sample (#221)", checkUnwindLanes},
		{"syscalls", "a known count is named and counted exactly, a known sleep is timed (#139)", checkSyscalls},
		{"fdclass", "read and write split by the class of fd they hit, and the split adds up (#176)", checkFdClasses},
		{"futex", "waits on a known word: counted, timed, named by the waiter (#89)", checkFutex},
		{"futexrace", "a lock's row created by waits ending on several CPUs at once counts every one (#251)", checkFutexRace},
		{"mapcalls", "mmap, mprotect, munmap and brk from threads released together: every call counted by memory, every exec mapping by security, no run skipped (#264)", checkMapCalls},
		{"retprobe", "ptop's own return probes on a C program's malloc, and another tracer's on a function that returns -2 and -512: the syscalls the kernel makes the program enter for them are none of its rows, and are counted apart, one a return (#336)", checkRetProbe},
		{"syscallrace", "a syscall's row created by calls ending on several CPUs at once counts every one (#251)", checkSyscallRace},
		{"goalloc", "two call sites at a known rate and ratio, and the census adds up (#108, #109)", checkGoAlloc},
		{"heap", "a C program's malloc, calloc and realloc sites: named, live bytes to the byte, the census adds up (#53, #109)", checkLibcHeap},
		{"uprobemulti", "gopause attached on the uprobe multi link, with and without CAP_SYS_ADMIN, and on the perf path behind it; the probe set says which (#218)", checkUprobeMulti},
		{"gopause", "forced GC cycles stop the world twice each, timed; a non-Go target is unsupported (#175)", checkGoPauses},
		{"jvmpause", "a JVM's forced full GCs are each a safepoint and a collection, counted and timed against the JVM's own counters; a non-JVM target is unsupported (#189)", checkJVMPauses},
		{"threads", "a sleep still going on counts in its window; a preempted thread waits in the run queue, not off-CPU (#150)", checkThreads},
		{"offcpu", "planted sleep, socket, poll, lock, disk and fault waits are each charged to their reason at their own function, timed; preemption never is; the reasons add up to the asleep time; a full stack map is partial (#228)", checkOffCPU},
		{"waits", "planted deadlocks, a convoy behind a socket read, idle pools and locks that record an owner or not are each named for what they wait on and who holds it; a wait older than the attach is a flagged lower bound; TCP requests acknowledged and unanswered, dropped, and held are each pending, timed by the kernel's own stamps, and the answered ones are not (#244)", checkWaits},
		{"waitsmusl", "under a pinned Alpine musl: an errorcheck, recursive or robust mutex names its owner from musl's word, a normal one records none, and a libc whose stack names nothing has no owner read (#244)", checkWaitsMusl},
		{"cost", "the heap probe's estimated cost per hit is within 2× of what an allocation costs with it attached (#154)", checkCost},
		{"budget", "--overhead-budget detaches the heap probe after three windows over it, says so, and leaves nothing spinning (#154)", checkBudget},
		{"io", "blocking reads land in their latency bucket; writes and unlinks are seen on every CPU (#159)", checkIO},
		{"ioring", "a record the io rings had no room for is counted, and explains every write named \"fd=N\" (#270)", checkIORing},
		{"shed", "a value a collector's queue sheds behind a slow consumer is counted, in the report and the export (#272)", checkShed},
		{"iowait", "no iowait without delay accounting; with it, a reader's wait on a thread that is not the leader, against its own clock (#204)", checkIOWait},
		{"restart", "a read or futex wait the kernel re-runs after a signal counts once; one that returned EINTR counts apart (#160, #164)", checkRestart},
		{"errors", "failed syscalls counted by syscall, errno and target class, judged by the table of expected errors; a re-run call is one call, an EINTR one failure; a full key table counts the rest (#242)", checkSyscallErrors},
		{"exits", "a child's exit status, signal and core dump as its parent's wait() reads them; a grace window; an OOM kill at its own and at an ancestor's limit, sent by the kernel (#241)", checkExits},
		{"gracewaits", "between a SIGTERM and the exit, each planted wait is charged to its reason from the SIGTERM on, a wait older than the attach is named apart, and nothing is read without offcpu (#241)", checkGraceWaits},
		{"configread", "a target's ConfigMap, Secret and sub-path mounts found from its mount table; each key's opens counted, the list cut with its census; after a planted kubelet update, read again or not, told by the inode inside the swap's interval; a renewed Secret, no byte of it read by ptop (#245)", checkConfigRead},
		{"saturation", "a burner capped at 20% CPU is throttled and stalls; lifting the cap shows mid-capture (#151, #153)", checkSaturation},
		{"hostpace", "a slower machine is not a slower process: the pace is the work's CPU time, and contention does not move it (#273)", checkHostPace},
		{"net", "socket ownership and bytes, against a peer in another process (#135, #142)", checkNetwork},
		{"neterrors", "refused connects, resets from a peer in another process, SYN retransmits and the connects closed while still connecting are each counted once, against the target's own sockets; another process's are not; --caps predicts what attaches (#56, #210, #236)", checkNetErrors},
		{"stopped", "a collector stopped while records keep coming leaves no reader behind", checkStopped},
		{"connfail", "a connect that timed out, one an ICMP ended and one the target gave up on are told apart; a reset that answered a send after a silence is placed by it, in the peer's histograms beside the sends answered, and one that came while a write was in flight answers it; a reset the target sent carries the kernel's reason, and a burst of them is short only by the runs the probe says the kernel skipped; its listeners' repeated SYN-ACKs are counted, the one listening before the attach too; another process's are not (#236)", checkConnFail},
		{"tplayout", "every tracepoint program reads its record where this kernel lays it out, checked against the format and the kernel's BTF; a child is named by its pid at its fork; a field planted elsewhere fails a probe that needs it, moves network to its kprobes, leaves lifecycle partial (#210)", checkTracepointLayouts},
		{"netorigin", "connections the target opened and accepted, idle and busy each way, are told apart on the wire, by origin and by endpoint (#195)", checkNetOrigin},
		{"zerowindow", "which side stopped reading: each side's zero window, the unread and unsent bytes, and the time data waited on a peer's window, graded against the target's own TCP_INFO and queues; a wait before the capture is not counted (#229)", checkZeroWindow},
		{"peerhealth", "each peer's connections: a delayed peer's handshakes and round trips read the delay; a connection per request and a keep-alive one are told apart by their opens, requests, bytes and lives; a connection older than the capture has round trips alone; callers are no peer, and are counted on their port (#229)", checkPeerHealth},
		{"dns", "planted resolvers and a glibc program: every query by resolver, type and outcome, the names that failed, a dropped query's retransmit and gap, a search list of five told from failures, DNS over TLS said to be unseen, no answered address anywhere, a cache's two legs, a full ring's losses (#237)", checkDNS},
		{"tlsmeta", "handshakes of an OpenSSL and a Go program: each row against what the server's own library negotiated, resumed, refused, closed and unanswered ones, STARTTLS and a proxy, every form of call, HTTP in the clear, and nothing copied but handshake records (#215)", checkTLSMeta},
		{"tlsverify", "an OpenSSL and a Go program that verify the server, take any, or check it themselves: what each library was told, by server and by the function that began the handshake, and the handshakes nothing could be read of (#215)", checkTLSVerify},
		{"tlsclassify", "an OpenSSL program's plaintext, planted by SSL_write, the _ex calls, a socket BIO, a memory BIO, connections older than the capture (#297), an SSL inside another, a non-blocking write made again, a call past the cap, a caller on its listener and a freed SSL's successor: each value counted by class at its destination, decoys not, nothing lost, and no planted value in the report or on the bus (#216)", checkTLSClassify},
		{"drops", "the target's packets that the kernel threw away, by its reason: to a closed port, into a full buffer each way, by a rule in the target's network namespace and by one of the machine's, against the rules' own counters; sockets older than the capture; another process's are not the target's, one that shares its listener too; what is of nobody known and what has no cause on lines of their own; a flood, and no room; unsupported before 5.17 (#232)", checkDrops},
		{"dbclient", "servers that speak PostgreSQL's and MySQL's first words and think for as long as they are told: the time to each answer and the time it lay unread, against the target's own clock; what tells a database, and what tells none; a request in pieces from two at once, a broken connection, one that waits, one older than the capture; a delay on the way in the round trip and the answer alike (#230)", checkDBClient},
		{"dbreal", "PostgreSQL and MySQL themselves, under pgbench and mysqlslap, with TLS and without: each known by what its client says first, and the time of the statements against what the client says of them (#230)", checkDBReal},
		{"modules", "a program's mapped files, sampled or not: libssl's build-id and package, a dlopen timed by its call, a library replaced on disk and one unloaded, a stripped one and one with no build-id; no package without a database, and no list at all without a reading (#290)", checkModules},
		{"blind", "a probe switched off says disabled, one that cannot attach says failed (#112)", checkBlind},
		{"unmatched", "a target filter that matches nothing fails every probe behind it, with both numbers; an idle target and a real filter fail nothing (#199)", checkUnmatched},
		{"tree", "ptop -- <command>: a script four levels deep, its plants and leaves each living milliseconds, counted exactly by path, by exit and by syscall, nothing from outside the tree; its exit code, stdout and stderr passed through; a SIGTERM passed on and a SIGINT left to the terminal; a SIGKILL death reported as one; what outlived it said (#226)", checkTree},
		{"startup", "ptop -- <command>: a start planted step by step: its milestones on the program's own clock, each thread's time by category and by phase adding up to the nanosecond, a dependency that refuses twice, one that never answers, a worker with no listener, a health check of its own that ends nothing (#243)", checkStartup},
		{"node", "ptop --node: two pods' execs, connects, accepts and credential changes, exact in a dumped window and attributed by name, a pod already gone included; a program written after its pod started told from one that was there; what the kernel's ring lost, counted (#214)", checkNode},
		{"names", "a glibc program that resolves and connects as told: each connection by its name, by several, by one whose time is over, or by none; what a child resolved is not its parent's, a refused connect has its name, an answer that was cut leaves no false unresolved, and a tunnel's zone stands apart from a CDN's; by pid and by cgroup (#217)", checkNames},
		{"resolver", "the names no answer on port 53 gave: a glibc, a musl and a Go program resolve and connect as told through a hosts file of their own, and each connection has its name; a short name and the answer that completed it are one, a child's lookup and an address dialled by its number give none; every call counted, its failures by code; a list that was cut, a ring with no room and a Go dialer laid out another way leave no false unresolved; a static program is unsupported (#217)", checkResolver},
		{"nodedns", "ptop --node: pods that ask planted resolvers by each shape of call: every failure exact by outcome and type in a summary with no name in it, a search list told from failures, a cache's two legs each its own, a full ring's losses with no invented timeout, estimates past the rate that is followed, the trigger (#237)", checkNodeDNS},
		{"nodefail", "ptop --node: a pod's exits, signals, OOM kill, refused, abandoned and reset connections, each a planted number of times, exact in a summary of the window; zeros for a pod that did nothing; no count where the ring, the class or an interval's edge leaves one in doubt (#234)", checkNodeFail},
		{"noderesets", "ptop --node: connections that are reset in seven ways, each told as after a silence, not, or not known: in an exchange, out of a silence, to a send by a peer that had forgotten the connection, repeated or acknowledged first; and the trigger on after_idle (#235)", checkNodeResets},
		{"nodelatency", "ptop --node: latency_above triggers on two pods: a peer behind a planted delay fires once, by its address, and again only once it was fast in between; a client of the pod's by the port it came to; a database that answers late by the mean of its answers, and one that does not answer by the time it is waited for; the other pod, whose peers are fast, never (#235)", checkNodeLatency},
		{"startfiles", "ptop -- <command>: the files a start opened and read, by the class of their path (system, volume, other, unclassified), and the opens that failed by errno; a fd copied and inherited, a FIFO whose open a signal stopped (#243)", checkStartFiles},
		{"nodestartup", "ptop --node: the start of each new container: a server's, graded as a command's is, while others start beside it; a worker that exits; one nobody connects to, at the end of its window; more at once than there are windows, which are counted, and the windows used again; a pod's pause, a service and a second exec, which are no starts (#243)", checkNodeStartup},
		{"noderunq", "ptop --node: how long a pod's threads wait for a CPU, by their own clocks, and who runs meanwhile: a hog, its own threads, its CPU quota by the kernel's count; sleeps that the kernel marks as waits are left out; the budget lets go of who ran before the waits (#238)", checkNodeRunq},
		{"nodestall", "ptop --node: what a pod's threads lose to the memory they have to free first, by the kernel's own counts: at the pod's limit, and on a machine a neighbour filled; and to the softirqs of a neighbour's packets (#238)", checkNodeStall},
		{"nodeblock", "ptop --node: how long a disk takes over its requests and whose they are, by the kernel's own counts: a pod that reads it, and one whose pages are written later by somebody else (#238)", checkNodeBlock},
		{"nodecred", "ptop --node: which pod fetched a cloud identity's credentials, by request to a metadata address and by file, and no secret of theirs anywhere (#225)", checkNodeCred},
		{"nodeclock", "ptop --node while the machine's clock is set back 100ms and forwards again: what ran before, between and after is in the dumps, each at the time the clock read then, and a window by those times holds it (#239)", checkNodeClock},
		{"nodehost", "ptop --node: what the machine itself did wrong: writes a full disk refused, errors an ext4 found in itself, and a container's process hung on a frozen filesystem, each counted under its class with its device, errno or owner; no zero while the kernel's hung-task detector is off (#239)", checkNodeHost},
		{"nodesender", "ptop --node: a pod's processes ended by its second container, by another pod, by the machine and by a program called runc inside and outside the pod, each told as what it is; and a container of Docker's and of Podman's ended by its real runtime (#353)", checkNodeSender},
		{"nodetrigger", "ptop --node: each condition armed on a pod fires on its own plant and no other; the window of a fire outlives the ring; a capture of the process, of its cgroup where there is none, skipped when it is gone or does not fit; a class lent to a trigger and taken back at its TTL (#235)", checkNodeTrigger},
		{"nodewaits", "ptop --node: a blocked_wait trigger on pods stuck behind a mutex, on a reply that does not come, with a thread in its read and with none, and on a disk that does not answer: each fires once, for its own kind, timed and named; a pool, a poll, an accept and a server between requests fire nothing, and what cannot be told is counted (#235)", checkNodeWaits},
		{"nodeinbound", "ptop --node: a pod's full accept queues and late handshakes, by listening port, IPv4 and IPv6, each a planted number of times and against the kernel's own counter; a listener with room and a pod with none told by nothing; a trigger on one port (#236)", checkNodeInbound},
		{"nodenolistener", "ptop --node: connects to a port nobody listens on, by the pod whose network namespace they came to, and whether the client was the pod, the machine or elsewhere, a planted number of each; segments of no connection not counted, and a scan counted whole (#236)", checkNodeNoListener},
		{"nodelimits", "ptop --node: two pods, one at its ceilings by the kernel's own errno and one short of them: accept queue, ports to a destination, descriptors, tasks, memory, connections tracked and neighbours, each read where it is held; and limit_near triggers that fire at them, once for each time they are reached (#231)", checkNodeLimits},
		{"nodetracked", "ptop --node: two pods behind the machine's network namespace, one in it and a host elsewhere, each with another number of connections the machine tracks: whose each is, who opened it and where most of them go (#231)", checkNodeTracked},
		{"nodeinotify", "ptop --node: pods at the kernel's ceilings on inotify instances and watches, by its own errno: two that share a user's, and one in a user namespace with ceilings of its own (#231)", checkNodeInotify},
		{"nodereached", "ptop --node: ports, descriptors and tasks refused to two pods at their ceilings, each a planted number of times by the errno the pod got, with the process, the destination or the cgroup whose limit it was; memory.max reached, a connect given up on and a machine with room told as none of them (#231)", checkNodeReached},
		{"nodeconfig", "ptop --node: a ConfigMap, a Secret and a projected volume replaced as the kubelet does, each told once by its pod, volume and kind at the time of the rename; a first payload, an emptyDir, a rename that fails and a container with the kubelet's layout told by nothing (#245)", checkNodeConfig},
		{"nodedrops", "ptop --node: packets the kernel threw away, each a planted number of times, by pod with its reason, function and addresses: a closed port, a reader with no room, a rule of the pod's own, and a rule of the machine's on what goes between two pods, comes from nobody's address, or is the machine's; a pod whose connections all worked at 0; more ports than there is room for still counted; a flood sampled; no room told as lost; a kernel without reasons told as that (#232)", checkNodeDrops},
		{"nodefull", "what a full disk or quota refuses is counted by pod, with the call, the errno, the device and the mount; /dev/full and a cgroup's attribute are no disk (#240)", checkNodeFull},
		{"nodedisk", "ptop --node: what two pods and the machine write to an ext4 of its own, to the byte, by the kind of place (a container's layer under an overlay, an emptyDir, a claim's volume on a filesystem of its own, a hostPath, a container's output that its runtime writes, an image's layers), with the file and the directory; an emptyDir in memory and an O_DIRECT write as none; a page written a thousand times as one; more files than there is room for still added up, and more places told as lost; a storm sampled (#240)", checkNodeDisk},
		{"nodesyscalls", "ptop --node: a pod's failed syscalls, each a planted number of times, exact by call, errno and what it was made on, with the ones the kernel re-ran counted as none; 21 kinds of failure of which 16 are kept and the rest still counted; a 32-bit call unnamed; a pod whose calls worked at 0; the class off, on for a trigger alone, and off again (#242)", checkNodeSyscalls},
		{"nodebudget", "ptop --node under a flood of connections: its estimate of its programs' cost against the kernel's, everything but the execs shed by the hard stop, said on the dumps that overlap it, and back once it is over (#220)", checkNodeBudget},
		{"report", "a --for window counts the calls made in it and not before, credits writes to their file, ends when its target exits (#156), and judges the fds open against the limit (#203)", checkReport},
	}
}

// checkFilters is the original purpose of this binary: inside containers and
// WSL, nested PID namespaces broke the target filter, and every axis read zero
// for a busy process. It burns CPU and makes write(2) calls for three seconds
// and checks that the pid filter and the cgroup filter both saw them.
func checkFilters(g *grader, pid int) {
	cpuT, err := bpf.OpenCPUTracer(bpf.TargetPID(pid))
	if err != nil {
		g.broken("filter", "pid filter, cpu", fmt.Errorf("OpenCPUTracer: %w", err))
		return
	}
	defer cpuT.Close()

	scT, err := bpf.OpenSyscallTracer(bpf.TargetPID(pid))
	if err != nil {
		g.broken("filter", "pid filter, syscalls", fmt.Errorf("OpenSyscallTracer: %w", err))
		return
	}
	defer scT.Close()

	// Second targeting mode (#94): the same workload, matched by cgroup subtree
	// instead of by pid. cgT stays nil when there is no subtree to target.
	var cgT *bpf.CPUTracer
	cgroupSpec, cgroupWhy := selfCgroup()
	if cgroupSpec != "" {
		cgT, err = bpf.OpenCPUTracer(bpf.TargetCgroup(cgroupSpec))
		if err != nil {
			g.broken("filter", "cgroup filter", fmt.Errorf("OpenCPUTracer(%s): %w", cgroupSpec, err))
		} else {
			defer cgT.Close()
			g.note("filter", "cgroup mode targeting %s", cgroupSpec)
		}
	}

	devnull, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err != nil {
		g.broken("filter", "workload", fmt.Errorf("open /dev/null: %w", err))
		return
	}
	defer devnull.Close()

	// Workload: CPU burn + real write(2) syscalls for 3 seconds.
	buf := []byte("x")
	var spin, writes uint64
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for i := 0; i < 50000; i++ {
			spin++
		}
		if _, err := devnull.Write(buf); err == nil {
			writes++
		}
	}
	_ = spin

	onCPU, err := cpuT.OnCPUNanos()
	g.check("filter", "pid filter, on-CPU over a 3s burn", err == nil && onCPU > 0,
		"> 0", readErr(time.Duration(onCPU).String(), err))

	stats, err := scT.Stats()
	var total uint64
	for _, s := range stats {
		total += s.Count
	}
	g.check("filter", "pid filter, syscalls", err == nil && total >= writes,
		fmt.Sprintf(">= %d (the write(2) calls made)", writes),
		readErr(fmt.Sprintf("%d across %d syscall ids", total, len(stats)), err))

	switch {
	case cgroupSpec == "":
		g.skip("filter", "cgroup filter", cgroupWhy)
	case cgT != nil:
		ns, err := cgT.OnCPUNanos()
		g.check("filter", "cgroup filter, on-CPU over a 3s burn", err == nil && ns > 0,
			"> 0", readErr(time.Duration(ns).String(), err))
	}
}

// readErr renders a reading, or the error that prevented it.
func readErr(got string, err error) string {
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	return got
}

// selfCgroup returns this process's cgroup v2 path, suitable as a --cgroup
// spec, or "" plus the reason there is nothing to target.
//
// Inside a cgroup namespace /proc/self/cgroup reads "0::/" — the process sees
// its own cgroup as the root — and targeting the root would mean tracing every
// process on the host, which the resolver refuses. That is a legitimate skip,
// not a failure.
func selfCgroup() (spec, why string) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", fmt.Sprintf("cannot read /proc/self/cgroup (%v)", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		// The unified hierarchy is the line with an empty controller list.
		rest, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		if p := strings.TrimSpace(rest); p != "" && p != "/" {
			return p, ""
		}
		return "", "this process sees its own cgroup as the root (cgroup namespace) — no subtree to target"
	}
	return "", "no cgroup v2 (unified) entry in /proc/self/cgroup — cgroup v1 only host"
}

func round(d time.Duration) time.Duration { return d.Round(time.Millisecond) }

// ─── CPU attribution (#125) ─────────────────────────────────────────────────

// cpuBurnSink keeps the burn loop from being optimized away.
var cpuBurnSink uint64

// cpuBurnHotLoop is the function the attribution axis is expected to name.
//
// Deliberately call-free arithmetic, and deliberately not inlined: the leaf
// frame of a sample taken inside it is then the function itself, so a failure
// means the axis attributed CPU to the wrong place — not that a helper got
// inlined somewhere unexpected. The deadline is checked in an outer loop so
// time.Now() is a rounding error in the sample distribution rather than a
// competing leaf.
//
//go:noinline
func cpuBurnHotLoop(d time.Duration) uint64 {
	var acc uint64
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		for i := 0; i < 20_000_000; i++ {
			acc = acc*1664525 + 1013904223
		}
	}
	return acc
}

// checkCPUAttribution is the gate for the sampled attribution axis: it burns
// CPU in a known function and fails unless the axis names THAT function.
//
// A counter that moves is not a counter that is right (#108), and for this axis
// "right" means the name. Three things are checked, because each one fails in a
// different direction:
//
//   - the burn window names cpuBurnHotLoop, with a majority of the samples;
//   - an idle window right afterwards attributes almost nothing, so the axis is
//     reporting what the target did rather than what it did once;
//   - the ACHIEVED sampling rate is reported beside the requested one, since
//     #108 measured them diverging by 10-20% on a quiet host.
func checkCPUAttribution(g *grader, pid int) {
	prof, err := bpf.OpenCPUProfiler(bpf.TargetPID(pid), bpf.CPUProfDefaultHz)
	if err != nil {
		g.broken("cpusite", "attribution", fmt.Errorf("OpenCPUProfiler: %w", err))
		return
	}
	defer prof.Close()

	sym, err := symbol.NewSymbolizer(pid)
	if err != nil {
		g.broken("cpusite", "attribution", fmt.Errorf("no symbolizer for self: %w", err))
		return
	}
	leaves := readLeaves(prof, sym)
	defer leaves.stop()

	// Clear whatever the attach window collected, then measure one burn.
	leaves.take()
	rate0, _ := prof.Rate()
	start := time.Now()
	cpuBurnSink += cpuBurnHotLoop(3 * time.Second)
	elapsed := time.Since(start)
	rate1, _ := prof.Rate()

	byFunc, total, unresolved := leaves.take()
	if !g.check("cpusite", "samples during a 3s burn", total > 0, "> 0", fmt.Sprint(total)) {
		return
	}
	// Not a frame-pointer problem: the leaf comes from the interrupted
	// registers, so it resolves with or without them (measured — a C target
	// built both ways differed only in stack depth). A miss here means no
	// sample reached the ring, or nothing symbolized the leaf at all.
	if !g.check("cpusite", "samples with a resolvable leaf", unresolved*2 <= total,
		"at least half", fmt.Sprintf("%d of %d", total-unresolved, total)) {
		return
	}

	top, topN := topFunc(byFunc)
	const wantFunc = "main.cpuBurnHotLoop"
	share := float64(topN) / float64(total) * 100
	g.check("cpusite", "hottest function", top == wantFunc,
		wantFunc, fmt.Sprintf("%s (%d/%d samples)", top, topN, total))
	// A correct axis puts nearly everything there; half is a floor that leaves
	// room for the runtime's own background work on a loaded machine.
	g.check("cpusite", "share of the burn in it", top == wantFunc && share >= 50,
		">= 50%", fmt.Sprintf("%.0f%% in %s", share, top))

	// The achieved rate, measured, beside the one that was asked for. Reported
	// rather than asserted: a loaded or tickless host legitimately delivers
	// fewer, and the point of publishing it is that nobody has to assume.
	if fired := rate1.Fired - rate0.Fired; fired > 0 && prof.NumCPU() > 0 {
		hz := float64(fired) / elapsed.Seconds() / float64(prof.NumCPU())
		g.note("cpusite", "sampler delivered %.0fHz per CPU of the %dHz requested", hz, prof.RequestedHz())
	}

	// Idle control: nothing is burning now, so almost nothing should be
	// attributed. An axis that keeps naming a function after the work stopped
	// is reporting its own history.
	time.Sleep(1500 * time.Millisecond)
	_, idleTotal, _ := leaves.take()
	g.check("cpusite", "samples in the 1.5s idle after the burn", idleTotal <= total/10,
		fmt.Sprintf("<= %d (a tenth of the burn's)", total/10), fmt.Sprint(idleTotal))
}

// leafCounts reads every sample the profiler delivers and sums them per
// function of their LEAF frame — the function actually executing when the
// sample was taken. This is a self-time profile: there is no walking past
// machinery here, the way the heap axis walks past the allocator, because on
// this axis the machinery IS where the time went.
type leafCounts struct {
	mu                sync.Mutex
	byFunc            map[string]uint64
	total, unresolved uint64
	done              chan struct{}
	prof              *bpf.CPUProfiler
}

func readLeaves(prof *bpf.CPUProfiler, sym *symbol.Symbolizer) *leafCounts {
	l := &leafCounts{byFunc: map[string]uint64{}, done: make(chan struct{}), prof: prof}
	go func() {
		defer close(l.done)
		var s bpf.CPUProfSample
		for {
			if err := prof.Read(&s); err != nil {
				if errors.Is(err, bpf.ErrClosed) {
					return
				}
				continue
			}
			leaf := s.PC
			if !s.Regs && len(s.FPStack) > 0 {
				leaf = s.FPStack[0]
			}
			name := ""
			if leaf != 0 {
				name = sym.Symbolize(leaf).Func
			}
			l.mu.Lock()
			l.total++
			if name == "" {
				l.unresolved++
			} else {
				l.byFunc[name]++
			}
			l.mu.Unlock()
		}
	}()
	return l
}

// take hands over the counts so far and starts again.
func (l *leafCounts) take() (byFunc map[string]uint64, total, unresolved uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	byFunc, total, unresolved = l.byFunc, l.total, l.unresolved
	l.byFunc, l.total, l.unresolved = map[string]uint64{}, 0, 0
	return byFunc, total, unresolved
}

// stop closes the profiler, which ends the reader, and waits for it.
func (l *leafCounts) stop() {
	_ = l.prof.Close()
	<-l.done
}

// topFunc returns the most-sampled function, ties broken by name so a failure
// message is reproducible.
func topFunc(byFunc map[string]uint64) (string, uint64) {
	names := make([]string, 0, len(byFunc))
	for name := range byFunc {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if byFunc[names[i]] != byFunc[names[j]] {
			return byFunc[names[i]] > byFunc[names[j]]
		}
		return names[i] < names[j]
	})
	if len(names) == 0 {
		return "", 0
	}
	return names[0], byFunc[names[0]]
}
