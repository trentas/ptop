package collector

import (
	"fmt"
	"sort"
	"strings"
)

// Turning individual subsystems off.
//
// Every collector has a cost, and they are not remotely equal. A tracepoint
// fires when the kernel reaches it; a uprobe on the allocator fires as often
// as the target allocates, which on a busy service is orders of magnitude more
// often than anything else ptop attaches. An operator watching a hot allocator
// may well want everything EXCEPT that, and until now the only choices were
// all of it or --no-ebpf.
//
// It is also what makes the overhead question answerable. "ptop costs N%" is
// not a fact about ptop, it is a fact about ptop's most expensive probe on one
// workload; measuring with and without a named subsystem is the only way to
// say which part the N% actually is.

// Subsystem names accepted by SetConfig.Disable. They match the names in
// ptop's own warnings, so a message about a subsystem tells you what to pass
// to switch it off.
//
// Naming one switches off EVERY lane it has, not just its eBPF one: the flag is
// a statement about what is running, and a subsystem that keeps reporting
// through its /proc reader after being disabled makes that statement false
// (#113). NewSet routes every subsystem through Set.enabled for exactly this
// reason. The corresponding view then simulates, as it does for any subsystem
// with no collector behind it.
const (
	SubsystemCPU = "cpu"
	// SubsystemCPUProf is the sampled per-function attribution axis (#125),
	// separate from SubsystemCPU on purpose: it is a second probe with its own
	// cost, answering WHERE rather than HOW MUCH, and an operator has to be
	// able to switch one off without losing the other.
	SubsystemCPUProf = "cpuprof"
	SubsystemThreads = "threads"
	// SubsystemOffCPU is where the threads' asleep time went, by reason and
	// call site (#228). Its own subsystem because it is its own cost: a
	// classifier and a user stack walk at every sleep of a target thread.
	SubsystemOffCPU = "offcpu"
	// SubsystemWaits is the threads blocked right now, what each waits for and
	// who holds the lock (#244): a snapshot every second, from a task
	// iterator and the target's memory.
	SubsystemWaits     = "waits"
	SubsystemMemory    = "memory"
	SubsystemHeap      = "heap"
	SubsystemSyscalls  = "syscalls"
	SubsystemIO        = "io"
	SubsystemNetwork   = "network"
	SubsystemFutex     = "futex"
	SubsystemSignals   = "signals"
	SubsystemLifecycle = "lifecycle"
	SubsystemSecurity  = "security"
	SubsystemTLS       = "tls"
	SubsystemFD        = "fd"
	// SubsystemGoPause is a Go target's stop-the-world pauses (#175). Its own
	// subsystem because it is its own pair of uprobes, and unsupported on a
	// target that is not a Go program.
	SubsystemGoPause = "gopause"
	// SubsystemJVMPause is a HotSpot JVM's safepoints and GC pauses (#189), the
	// twin of SubsystemGoPause: its own uprobes, unsupported on a target that
	// is not a JVM.
	SubsystemJVMPause = "jvmpause"
	// SubsystemModules is the files the target has mapped executable, with
	// their build-ids and packages (#290). /proc only: it runs under --no-ebpf.
	SubsystemModules = "modules"
	// SubsystemCPUDemand is the CPU the target's cgroup used in each enforcement period
	// of its quota (#223). From cpu.stat: it runs under --no-ebpf, without the runnable
	// threads.
	SubsystemCPUDemand = "cpudemand"
	// SubsystemDNS is the DNS queries the target sends and what became of each
	// (#237).
	SubsystemDNS = "dns"
	// SubsystemResolver is the names the target asked its resolver for:
	// getaddrinfo, and Go's dialer (#217). Its own uprobes, unsupported on a
	// target with neither.
	SubsystemResolver = "resolver"
	// SubsystemDrops is the target's packets that the kernel threw away (#232).
	SubsystemDrops = "drops"
	// SubsystemDBClient is how long the target's databases take to answer (#230).
	SubsystemDBClient = "dbclient"
	// SubsystemDB is the statements the target, a database server, runs, by template
	// (#213). Off unless SetConfig.DB.
	SubsystemDB = "db"
	// SubsystemStartup is a command's start, from its exec to the first
	// connection it takes (#243): `ptop -- <command>` alone.
	SubsystemStartup = "startup"
	// SubsystemTLSMeta is how the target negotiates TLS, from the handshakes'
	// own records (#215). SubsystemTLS is the plaintext.
	SubsystemTLSMeta = "tlsmeta"
	// SubsystemTLSVerify is whether its TLS clients verify the certificate, at the
	// library (#215). It counts beside tlsmeta, and does not run without it.
	SubsystemTLSVerify = "tlsverify"
)

// knownSubsystems is the full set, used to reject a typo rather than let it
// silently disable nothing — the failure mode of a misspelled --disable is a
// benchmark that measures the wrong configuration and reports it confidently.
var knownSubsystems = map[string]bool{
	SubsystemCPU: true, SubsystemCPUProf: true, SubsystemThreads: true, SubsystemMemory: true,
	SubsystemHeap: true, SubsystemSyscalls: true, SubsystemIO: true,
	SubsystemNetwork: true, SubsystemFutex: true, SubsystemSignals: true,
	SubsystemLifecycle: true, SubsystemSecurity: true, SubsystemTLS: true,
	SubsystemFD: true, SubsystemGoPause: true, SubsystemJVMPause: true,
	SubsystemOffCPU: true,
	SubsystemWaits:  true, SubsystemModules: true, SubsystemDNS: true, SubsystemTLSMeta: true, SubsystemTLSVerify: true,
	SubsystemResolver: true,
	SubsystemStartup:  true,
	SubsystemDrops:    true,
	SubsystemDBClient: true, SubsystemCPUDemand: true, SubsystemDB: true,
}

// ParseDisable turns a comma-separated subsystem list into the set
// SetConfig.Disable takes. An empty or whitespace-only string yields nil.
//
// An unknown name is an error, not a warning: the whole point of the flag is
// to be sure which probes are running.
func ParseDisable(spec string) (map[string]bool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	out := make(map[string]bool)
	for _, raw := range strings.Split(spec, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if !knownSubsystems[name] {
			return nil, fmt.Errorf("unknown subsystem %q; known: %s", name, KnownSubsystems())
		}
		out[name] = true
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// ParseEnable reads the subsystems to run that are off by default (--enable): db alone.
func ParseEnable(spec string) (db bool, err error) {
	names, err := ParseDisable(spec)
	for name := range names {
		if name != SubsystemDB {
			return false, fmt.Errorf("%q is not one that is off by default: %s is", name, SubsystemDB)
		}
	}
	return names[SubsystemDB], err
}

// ParseOnly is ParseDisable's complement (#156): spec names the subsystems to
// run, and the set it returns disables every other one. An allowlist is the
// safer shape for a caller that asks for what it needs, such as an agent
// running a bounded capture: a subsystem added in a later release stays off
// until it is named.
func ParseOnly(spec string) (map[string]bool, error) {
	keep, err := ParseDisable(spec)
	if err != nil {
		return nil, err
	}
	if len(keep) == 0 {
		return nil, fmt.Errorf("names no subsystem; known: %s", KnownSubsystems())
	}
	out := make(map[string]bool, len(knownSubsystems))
	for name := range knownSubsystems {
		if !keep[name] {
			out[name] = true
		}
	}
	return out, nil
}

// KnownSubsystems lists every accepted name, sorted, for help text and errors.
func KnownSubsystems() string {
	return strings.Join(SubsystemNames(), ", ")
}

// SubsystemNames lists every subsystem name --disable and --probes accept,
// sorted.
func SubsystemNames() []string {
	names := make([]string, 0, len(knownSubsystems))
	for n := range knownSubsystems {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// off reports whether a subsystem was disabled.
func (cfg SetConfig) off(name string) bool { return cfg.Disable[name] }
