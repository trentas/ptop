package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	_ "net/http/pprof" // registers /debug/pprof handlers on http.DefaultServeMux
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/mcp"
	"github.com/trentas/ptop/internal/node"
	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/internal/tui"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
	"github.com/trentas/ptop/pkg/symbol"
)

func main() {
	pid := flag.Int("pid", 0, "PID of the process to inspect (required)")
	fps := flag.Int("fps", 5, "TUI refresh rate (frames per second)")
	noEBPF := flag.Bool("no-ebpf", false, "Degraded mode: use only /proc, no eBPF (useful for development)")
	export := flag.Bool("export", false, "Save JSON snapshot on exit (equivalent to the 'e' key)")
	serveAddr := flag.String("serve", "", "Headless mode: stream events over gRPC instead of the TUI (unix:///path or tcp://host:port)")
	serveTLSCert := flag.String("serve-tls-cert", "", "--serve over TLS: PEM server certificate (needs --serve-tls-key; tcp:// only)")
	serveTLSKey := flag.String("serve-tls-key", "", "--serve over TLS: PEM server private key (needs --serve-tls-cert)")
	serveTLSClientCA := flag.String("serve-tls-client-ca", "", "--serve over mTLS: PEM CA bundle; subscribers must present a certificate signed by it")
	serveInsecure := flag.Bool("serve-insecure", false, "Allow a PLAINTEXT tcp:// --serve endpoint (unencrypted, unauthenticated) — deliberate opt-in")
	withTUI := flag.Bool("tui", false, "With --serve: also run the TUI on the same collectors (without --serve the TUI is already the default)")
	maxTargets := flag.Int("serve-max-targets", 0, "With --serve and no --pid: how many processes to observe at once (0 = default)")
	cgroupSpec := flag.String("cgroup", "", "Target a cgroup subtree instead of one PID — a cgroup path or a container id (requires --serve and eBPF)")
	tls := flag.Bool("tls", false, "Capture TLS payload metadata (direction/fd/byte count) via libssl uprobes — OFF by default (#55)")
	tlsBytes := flag.Int("tls-bytes", 0, "Also capture up to N bytes of PLAINTEXT per TLS call (implies --tls; 0=metadata only, max 4096). Sensitive: may include credentials/PII")
	tlsClassify := flag.Bool("tls-classify", false, "Count personal data and secrets in the target's TLS plaintext, by class and destination, never the text (#216). Not with --tls")
	enableSpec := flag.String("enable", "", "Comma-separated subsystems to collect that are off by default: db (#213), the statements a PostgreSQL or MySQL server runs, by a template with no literal in it. With --pid on the server, or --cgroup")
	disableSpec := flag.String("disable", "", "Comma-separated subsystems NOT to collect, e.g. --disable heap. Known: "+collector.KnownSubsystems())
	debuginfod := flag.Bool("debuginfod", false, "Resolve symbols for STRIPPED modules from the debuginfod servers in $DEBUGINFOD_URLS, keyed by build-id. Network lookup is off unless asked for")
	debuginfodURLs := flag.String("debuginfod-urls", "", "debuginfod servers to query, comma/space separated (implies --debuginfod; overrides $DEBUGINFOD_URLS)")
	symbolCache := flag.String("symbol-cache", "", "Local symbol store, <dir>/<build-id>/debuginfo — read before any network and written after a fetch. Alone it resolves offline from an unpacked vendor bundle")
	startupWindow := flag.Duration("startup-window", collector.StartupDefaultWindow, "With -- <command>: how long to follow its start for, if nobody connects to it and it does not exit first (at most 10m) (#243)")
	overheadBudget := flag.Float64("overhead-budget", 0, "Detach the heap probe, and what the db probe can do without and then all of it, when its estimated cost stays above this % of the target's own CPU for three windows in a row, and say so on the stream (e.g. 5). 0 never detaches. Not given, heap is not detached and db is at 10")
	heapSample := flag.Uint64("heap-sample-bytes", bpf.GoAllocDefaultSampleBytes, "Go allocation lane: bytes allocated between recorded call-site samples. 0 records every allocation — exact per site, and a large multiple of the target's own CPU time")
	cpuProfHz := flag.Int("cpu-sample-hz", bpf.CPUProfDefaultHz, "CPU attribution axis: stack samples per second per CPU. Names the functions the target runs in, beside the exact on-CPU nanoseconds")
	pprofAddr := flag.String("pprof", "", "Dev: serve net/http/pprof on this addr (e.g. localhost:6060) for profiling ptop itself")
	var showCaps capsFlag
	flag.Var(&showCaps, "caps", "Print which capabilities this ptop holds, which collectors will therefore run on this kernel and which only in part, and exit. --caps=json prints it as JSON")
	showVer := flag.Bool("version", false, "Print version and exit")
	forDur := flag.Duration("for", 0, "Capture for this long once every probe has attached, print a bounded JSON report on stdout and exit (1s to 5m, e.g. 10s). With --pid or --cgroup; no TUI, no server")
	topN := flag.Int("top", report.DefaultTopN, "With --for: the most entries any list in the report carries (1 to 50)")
	probesSpec := flag.String("probes", "", "With --for: the only subsystems to run, comma-separated. Without it --for runs every one but heap. Known: "+collector.KnownSubsystems())
	mcpMode := flag.Bool("mcp", false, "Serve the --for capture to an agent as an MCP tool, over stdio. Needs a scope: --mcp-allow-uid, --mcp-allow-cgroup or --mcp-allow-any")
	mcpAllowUID := flag.String("mcp-allow-uid", "", "With --mcp: capture only processes running as these uids or users, comma-separated (every uid of the process: real, effective, saved, fs)")
	mcpAllowCgroup := flag.String("mcp-allow-cgroup", "", "With --mcp: capture processes and cgroups under these cgroup paths or container ids, comma-separated")
	mcpAllowAny := flag.Bool("mcp-allow-any", false, "With --mcp: let the agent capture any process on the host — deliberate opt-in")
	reportPath := flag.String("report", "", "With -- <command>: write the JSON capture report of the command's tree here when the command exits (#226)")
	var nodeMode nodeFlags
	flag.BoolVar(&nodeMode.on, "node", false, "Node mode: record every process on the machine into a ring in memory, and send a window of it only when a client of --serve asks (#214)")
	flag.StringVar(&nodeMode.events, "events", node.DefaultClasses, "With --node: the event classes to record, comma-separated. Known: "+node.KnownClasses())
	flag.IntVar(&nodeMode.ringBytes, "node-ring-bytes", node.DefaultRingBytes, "With --node: the most memory the security-core events take, in bytes")
	flag.IntVar(&nodeMode.failureRingBytes, "node-failure-ring-bytes", node.DefaultFailureRingBytes, "With --node: the most memory the failure events take, in bytes")
	flag.DurationVar(&nodeMode.ringAge, "node-ring-age", node.DefaultRingAge, "With --node: the oldest a recorded event gets")
	flag.Float64Var(&nodeMode.maxCPU, "node-max-cpu", node.DefaultMaxCPUPct, "With --node: the CPU it may cost, probes and ptop together, in % of one core. Over it, event kinds are shed in a fixed order, and dumps say when (#220)")
	flag.IntVar(&nodeMode.maxMemory, "node-max-memory", node.DefaultMaxMemoryBytes>>20, "With --node: the memory it may take, in MiB. Over it, the rings hold less")
	flag.IntVar(&nodeMode.maxTriggers, "node-max-triggers", node.DefaultMaxTriggers, "With --node: how many triggers clients may have armed at once. 0: none (#235)")
	flag.BoolVar(&nodeMode.dryRun, "dry-run", false, "With --node: print the budget, how it is measured and what is shed first, and exit")
	var dbPeers dbPeerFlag
	flag.Var(&dbPeers, "db-peer", "A server that is a database, host:port=kind (10.0.0.5:6432=postgresql, :6379=redis for any host), for one that is neither PostgreSQL nor MySQL or that ptop would know by its port alone. Repeat for more (#230)")
	flag.Parse()

	// Which flags were given at all: a default and an explicit value can mean
	// different things (--overhead-budget under --for).
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })

	// `ptop [flags] -- <command>` (#226): the command and everything it
	// spawns, observed from before it starts to its exit.
	cmdArgs, err := commandArgs(os.Args[1:], flag.Args())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if err := checkCommandFlags(len(cmdArgs) > 0, *reportPath, *export, *startupWindow, given); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(exitPtopFailed)
	}

	// --mcp (#187) owns stdout: the protocol is the stdout stream, and one stray
	// write breaks the session. So it is taken first, before anything prints,
	// and everything else that writes to stdout lands on stderr.
	var mcpOut *os.File
	if *mcpMode {
		var err error
		if mcpOut, err = mcp.TakeStdout(); err != nil {
			fmt.Fprintf(os.Stderr, "error: --mcp: %v\n", err)
			os.Exit(1)
		}
	}
	if err := checkMCPFlags(*mcpMode, given); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	var mcpScope mcp.Scope
	if *mcpMode {
		var err error
		if mcpScope, err = mcp.ParseScope(*mcpAllowAny, *mcpAllowUID, *mcpAllowCgroup); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
	}

	// 0 on the command line reads as "off" — off meaning no sampling, i.e.
	// every allocation recorded. SetConfig cannot spell it that way (there its
	// zero value has to mean the safe default, see collector.SetConfig), so the
	// translation happens once, here.
	heapSampleBytes := *heapSample
	if heapSampleBytes == 0 {
		heapSampleBytes = collector.HeapSampleEveryAllocation
	}

	if *showVer {
		fmt.Println(versionLine(buildIdentity()))
		os.Exit(0)
	}

	// --caps answers, before a target is even chosen, the question the probe
	// set used to answer only by what was missing from the output (#117):
	// which collectors these privileges can actually run. It needs no pid and
	// attaches nothing, so it works on a host being provisioned.
	switch showCaps {
	case capsText:
		fmt.Print(bpf.GetCapStatusWithAttachPoints().CapReport())
		os.Exit(0)
	case capsJSON:
		out, err := bpf.GetCapStatusWithAttachPoints().CapJSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: --caps=json: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(out))
		os.Exit(0)
	}

	if err := checkNodeFlags(nodeMode, *serveAddr, given); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if nodeMode.on {
		if nodeMode.dryRun {
			fmt.Print(nodeMode.options().Budget.Describe(nodeMode.options().TotalRingBytes(), nodeMode.ringAge))
			return
		}
		startPprof(*pprofAddr)
		runNode(*serveAddr, nodeMode.options(),
			serve.Options{Build: buildIdentity(), TLS: serve.TLSOptions{
				CertFile: *serveTLSCert, KeyFile: *serveTLSKey, ClientCAFile: *serveTLSClientCA, AllowInsecure: *serveInsecure,
			}})
		return
	}

	// Rejected here, before anything attaches: a typo in --disable must not
	// leave the subsystem running while the operator believes it is off.
	if *overheadBudget < 0 {
		fmt.Fprintln(os.Stderr, "error: --overhead-budget must be a percentage ≥ 0 (0 is off)")
		os.Exit(2)
	}
	disable, err := collector.ParseDisable(*disableSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --disable: %v\n", err)
		os.Exit(1)
	}

	// --for (#156) is its own mode, with its own defaults. A wrong combination
	// is a usage error, exit 2, so an agent tells it from a capture that ran.
	capture := *forDur != 0
	command := len(cmdArgs) > 0
	budget := *overheadBudget
	if err := checkTLSClassifyFlags(*tlsClassify, *tls || *tlsBytes > 0, capture, *probesSpec, disable); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	if !command {
		if err := checkCaptureFlags(*forDur, *topN, *probesSpec, *disableSpec, *serveAddr, *withTUI,
			*tls || *tlsBytes > 0, given); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
	}
	if command {
		// A command's tree takes --probes and --disable as --for does. Heap
		// attaches into one process and is out of the tree's scope anyway.
		if disable, err = serve.CaptureDisable(*probesSpec, disable); err != nil {
			fmt.Fprintf(os.Stderr, "error: --probes: %v\n", err)
			os.Exit(exitPtopFailed)
		}
	}
	if capture {
		if disable, err = serve.CaptureDisable(*probesSpec, disable); err != nil {
			fmt.Fprintf(os.Stderr, "error: --probes: %v\n", err)
			os.Exit(2)
		}
		// Heap is off unless named. Named, its cost is bounded: above ~1M
		// allocations a second it is the whole cost of the capture.
		if !disable[collector.SubsystemHeap] && !given["overhead-budget"] {
			budget = serve.CaptureHeapBudgetPct
		}
	}

	// The statements a database server runs (#213): asked for by --enable, or by naming it as
	// what a capture runs.
	enableDB, err := collector.ParseEnable(*enableSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --enable: %v\n", err)
		os.Exit(2)
	}
	enableDB = enableDB || (capture || command) && *probesSpec != "" && !disable[collector.SubsystemDB]
	dbBudget := 0.0 // its own default
	if given["overhead-budget"] {
		if dbBudget = *overheadBudget; dbBudget == 0 {
			dbBudget = -1 // never
		}
	}

	// Off-ELF symbols (#119). Resolved here so a bad server URL is a startup
	// error rather than a warning per stripped module, mid-capture.
	symbolOpts, err := symbolOptions(*debuginfod, *debuginfodURLs, *symbolCache)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// One target, named one of two ways (#94). Everything that cannot hold for a
	// cgroup subtree is rejected here rather than half-working later. A
	// command's tree is the third way, and checkCommandFlags took it.
	if err := checkTargetFlags(*pid, *cgroupSpec, *serveAddr, *noEBPF, *withTUI, capture, *mcpMode); err != nil && !command {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		fmt.Fprintln(os.Stderr, "usage: ptop --pid <PID> [--fps 5] [--no-ebpf] [--export]")
		fmt.Fprintln(os.Stderr, "       ptop --pid <PID> --for 10s [--probes cpu,syscalls,io] [--top 10]")
		fmt.Fprintln(os.Stderr, "       ptop --report <file> -- <command> [args...]  (the command and everything it starts)")
		fmt.Fprintln(os.Stderr, "       ptop --pid <PID> --serve unix:///run/ptop.sock")
		fmt.Fprintln(os.Stderr, "       ptop --pid <PID> --serve tcp://<ip>:50051 --serve-tls-cert <crt> --serve-tls-key <key>")
		fmt.Fprintln(os.Stderr, "       ptop --cgroup <path|container-id> --serve tcp://127.0.0.1:50051")
		fmt.Fprintln(os.Stderr, "       ptop --serve unix:///run/ptop.sock          (no --pid: subscribers pick the target)")
		fmt.Fprintln(os.Stderr, "       ptop --node --serve unix:///run/ptop.sock   (record every process; clients ask for a window)")
		fmt.Fprintln(os.Stderr, "       ptop --mcp --mcp-allow-uid <uids>           (the --for capture as an MCP tool, over stdio)")
		fmt.Fprintln(os.Stderr, "       ptop --caps                                 (which collectors these privileges run)")
		fmt.Fprintln(os.Stderr, "       ptop --version")
		os.Exit(1)
	}

	// With no target of our own the pid arrives per subscriber, and the server
	// checks each one when it starts that target's collectors (#72).
	if *cgroupSpec == "" && *pid != 0 {
		if err := checkPIDExists(*pid); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	}

	startPprof(*pprofAddr)

	// caps stays zero unless the eBPF lane is actually in play; the advisory
	// below reads it and prints nothing for a zero value.
	var caps bpf.CapStatus
	if !*noEBPF {
		// Build vs runtime diagnostic:
		//   - Available = false → binary was built WITHOUT `-tags=ebpf`.
		//     Not a permission error; it's the wrong build. Falls back to
		//     /proc on Linux, or to libproc on macOS (Tier 1, see #22).
		//   - Available = true but insufficient caps → fatal error before
		//     the TUI starts, with detailed message from Diagnose().
		if !bpf.Available {
			if runtime.GOOS == "darwin" {
				fmt.Fprintln(os.Stderr, "[ptop] macOS Tier 1 mode — collectors run via libproc + Mach.")
				fmt.Fprintln(os.Stderr, "       Some panels (syscalls F2, lock graph in F7, per-file I/O")
				fmt.Fprintln(os.Stderr, "       latency in F5) are structurally unavailable on macOS; see ?.")
			} else {
				fmt.Fprintln(os.Stderr, "[ptop] eBPF is not embedded in this binary")
				fmt.Fprintln(os.Stderr, "       Run `make build-ebpf` (Linux + libbpf-dev) to enable it.")
				fmt.Fprintln(os.Stderr, "       Continuing in /proc-only mode.")
			}
			fmt.Fprintln(os.Stderr, "")
		} else {
			caps = bpf.GetCapStatus()
			if diag := caps.Diagnose(); diag != "" {
				fmt.Fprintln(os.Stderr, "error: eBPF not available")
				fmt.Fprintln(os.Stderr, "")
				fmt.Fprint(os.Stderr, diag)
				os.Exit(1)
			}
			switch {
			case *mcpMode:
				fmt.Fprintln(os.Stderr, "[ptop] eBPF embedded, kernel supports it. Tracers start per capture, and stop with it.")
			case *serveAddr != "" && *pid == 0 && *cgroupSpec == "":
				// On-demand mode loads nothing until a subscriber names a pid,
				// so don't claim tracers are starting (#72).
				fmt.Fprintln(os.Stderr, "[ptop] eBPF embedded, kernel supports it. Tracers start per target, on subscribe.")
			default:
				fmt.Fprintln(os.Stderr, "[ptop] eBPF embedded, kernel supports it. Starting tracers...")
			}
		}
	}

	// TLS payload capture (#55) is opt-in. --tls-bytes implies --tls. Clamp the
	// per-call byte cap to [0, 4096] and warn loudly when plaintext is captured,
	// since it can include credentials/PII.
	tlsEnabled := *tls || *tlsBytes > 0
	tlsCap := *tlsBytes
	if tlsCap < 0 {
		tlsCap = 0
	}
	if tlsCap > 4096 {
		fmt.Fprintf(os.Stderr, "[ptop] --tls-bytes %d clamped to 4096 (per-call cap)\n", *tlsBytes)
		tlsCap = 4096
	}
	if tlsEnabled && tlsCap > 0 {
		fmt.Fprintf(os.Stderr, "[ptop] ⚠ TLS plaintext capture ON (--tls-bytes %d): events carry decrypted\n", tlsCap)
		fmt.Fprintln(os.Stderr, "       payload bytes (credentials/PII). Keep the stream/export private.")
	}

	// Loading is not the same as loading everything (#117). CAP_BPF +
	// CAP_PERFMON get past Diagnose and still leave collectors out, and a
	// collector that never attached is indistinguishable downstream from a
	// target that never did the thing — so it is said here, before the run,
	// rather than left to be inferred from an axis of zeros. Subsystems the
	// operator already switched off are not a gap and are not mentioned.
	notAsked := map[string]bool{}
	for name := range disable {
		notAsked[name] = true
	}
	if !enableDB {
		notAsked[collector.SubsystemDB] = true
	}
	if !tlsEnabled && !*tlsClassify {
		notAsked[collector.SubsystemTLS] = true
	}
	notAsked[bpf.NodeProbe] = true
	if adv := caps.StartupAdvisory(notAsked); adv != "" {
		fmt.Fprint(os.Stderr, adv)
	}

	// Everything about WHAT to collect, in one value: the target is filled in
	// per call site below (a fixed pid, a cgroup, or a subscriber's pid).
	base := collector.SetConfig{
		NoEBPF: *noEBPF, TLS: tlsEnabled, TLSMaxBytes: tlsCap, TLSClassify: *tlsClassify,
		Disable: disable, HeapSampleBytes: heapSampleBytes, Symbols: symbolOpts,
		CPUProfHz: *cpuProfHz, OverheadBudgetPct: budget, StartupWindow: *startupWindow, DBPeers: dbPeers,
		DB: enableDB, DBBudgetPct: dbBudget,
	}

	// Transport security of the event stream (#95) — distinct from --tls, which
	// captures the *target's* TLS payload. It configures the --serve endpoint,
	// so it is meaningless (and probably a mistake) without one.
	serveTLS := serve.TLSOptions{
		CertFile:      *serveTLSCert,
		KeyFile:       *serveTLSKey,
		ClientCAFile:  *serveTLSClientCA,
		AllowInsecure: *serveInsecure,
	}
	if *serveAddr == "" && (serveTLS.CertFile != "" || serveTLS.KeyFile != "" ||
		serveTLS.ClientCAFile != "" || serveTLS.AllowInsecure) {
		fmt.Fprintln(os.Stderr, "error: --serve-tls-*/--serve-insecure configure the --serve endpoint, but --serve was not given")
		os.Exit(1)
	}

	// The capture, offered to an agent (#187).
	if *mcpMode {
		runMCP(mcpOut, base, mcpScope, given["overhead-budget"])
		return
	}

	// A command's tree, then a report (#226).
	if command {
		opts := serve.CaptureOptions{TopN: *topN, ListCap: report.CollectorListCap, Build: buildIdentity()}
		if *export {
			opts.JSONLPath = tui.AbsPath(fmt.Sprintf("ptop-events-%s.jsonl", time.Now().Format("20060102-150405")))
		}
		runCommand(cmdArgs, base, opts, *reportPath)
		return
	}

	// A fixed window, then a report (#156).
	if capture {
		opts := serve.CaptureOptions{For: *forDur, TopN: *topN, ListCap: report.CollectorListCap, Build: buildIdentity()}
		if *export {
			opts.JSONLPath = tui.AbsPath(fmt.Sprintf("ptop-events-%s.jsonl", time.Now().Format("20060102-150405")))
		}
		runCapture(fixedTarget(*pid, *cgroupSpec), base, opts)
		return
	}

	// Headless mode: serve the collector stream over gRPC instead of the TUI.
	if *serveAddr != "" {
		target := fixedTarget(*pid, *cgroupSpec)

		opts := serve.Options{TLS: serveTLS, Build: buildIdentity()}
		if *export {
			// Absolute, because a --serve process rarely shares a working
			// directory with whoever will go looking for the file.
			opts.JSONLPath = tui.AbsPath(fmt.Sprintf("ptop-events-%s.jsonl", time.Now().Format("20060102-150405")))
		}
		// No --pid and no --cgroup: serve whatever pid each subscriber asks
		// for, starting and stopping collectors with its subscribers (#72).
		if *pid == 0 && *cgroupSpec == "" {
			opts.MaxTargets = *maxTargets
			if *export {
				fmt.Fprintln(os.Stderr, "error: --export needs a fixed target (--pid): an event export names one target in its header")
				os.Exit(1)
			}
			runServeOnDemand(*serveAddr, base, opts)
			return
		}

		var tuiCfg *tui.Config
		if *withTUI {
			tuiCfg = &tui.Config{PID: *pid, FPS: *fps, NoEBPF: *noEBPF, TLS: tlsEnabled, TLSMaxBytes: tlsCap, TLSClassify: *tlsClassify, Disable: disable, HeapSampleBytes: heapSampleBytes, CPUProfHz: *cpuProfHz, Symbols: symbolOpts, OverheadBudgetPct: budget, DBPeers: dbPeers, DB: enableDB, DBBudgetPct: dbBudget}
		}
		runServe(*serveAddr, target, base, opts, tuiCfg)
		return
	}

	runTUI(tui.Config{
		PID:               *pid,
		FPS:               *fps,
		NoEBPF:            *noEBPF,
		Export:            *export,
		TLS:               tlsEnabled,
		TLSMaxBytes:       tlsCap,
		TLSClassify:       *tlsClassify,
		Disable:           disable,
		HeapSampleBytes:   heapSampleBytes,
		CPUProfHz:         *cpuProfHz,
		Symbols:           symbolOpts,
		OverheadBudgetPct: budget,
		DBPeers:           dbPeers,
		DB:                enableDB,
		DBBudgetPct:       dbBudget,
	})
}

// symbolOptions resolves the off-ELF symbol sources (#119) from the flags and
// the environment.
//
// The network stays off unless it was asked for, so DEBUGINFOD_URLS alone does
// nothing: --debuginfod is what reads it, and --debuginfod-urls names servers
// outright. --symbol-cache alone is the offline shape — a vendor symbol bundle
// unpacked into <dir>/<build-id>/debuginfo, resolved with no server at all.
//
// A cache directory is only defaulted once some source is in play; with no flag
// at all ptop reads nothing off-image, not even from disk.
func symbolOptions(enable bool, urls, cacheDir string) (symbol.Options, error) {
	var o symbol.Options
	switch {
	case urls != "":
		o.URLs = symbol.ParseDebuginfodURLs(urls)
		if len(o.URLs) == 0 {
			return o, fmt.Errorf("--debuginfod-urls %q names no server", urls)
		}
	case enable:
		o.URLs = symbol.DebuginfodURLsFromEnv()
		if len(o.URLs) == 0 {
			return o, errors.New("--debuginfod needs servers: set $DEBUGINFOD_URLS or pass --debuginfod-urls")
		}
	}

	switch {
	case cacheDir != "":
		abs, err := filepath.Abs(cacheDir)
		if err != nil {
			return symbol.Options{}, fmt.Errorf("--symbol-cache %s: %w", cacheDir, err)
		}
		o.CacheDir = abs
	case len(o.URLs) > 0:
		o.CacheDir = symbol.DefaultCacheDir()
	}

	// A URL that cannot be turned into a request is a typo, and a typo that
	// only surfaces as a per-module warning during a capture is a typo nobody
	// sees in time.
	for _, u := range o.URLs {
		if err := symbol.ValidateDebuginfodURL(u); err != nil {
			return symbol.Options{}, fmt.Errorf("debuginfod server %q: %w", u, err)
		}
	}
	o.Timeout = symbol.DebuginfodTimeoutFromEnv()
	return o, nil
}

// runServeOnDemand serves targets its subscribers pick (#72): no collectors run
// until someone subscribes to a pid, and a target's collectors are released
// when its last subscriber disconnects. Everything about a single target is
// built exactly as runServe builds its one — same Set config, same resolver.
func runServeOnDemand(addr string, base collector.SetConfig, opts serve.Options) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	factory := func(ctx context.Context, pid int) (*collector.Feed, serve.StackResolver, error) {
		cfg := base
		cfg.PID = pid
		feed := collector.StartFeed(ctx, cfg)
		return feed, stackResolverFor(feed.Set), nil
	}

	if err := serve.RunOnDemand(ctx, addr, factory, opts); err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		os.Exit(1)
	}
}

// stackResolverFor builds the ResolveStack backing for one target. The heap
// (#54), futex (#89) and cpuprof (#125) collectors each own a stack tracer +
// symbolizer, and
// wire ids are namespaced by source, so one combined resolver serves both. Only
// a collector that actually started is registered — a nil pointer stored in the
// map would still read as a non-nil interface.
func stackResolverFor(set *collector.Set) serve.StackResolver {
	resolvers := make(map[serve.StackSource]serve.StackResolver, 2)
	if set.HeapEBPF != nil {
		resolvers[serve.StackSourceHeap] = set.HeapEBPF
	}
	if set.FutexEBPF != nil {
		resolvers[serve.StackSourceFutex] = set.FutexEBPF
	}
	if set.CPUProfEBPF != nil {
		resolvers[serve.StackSourceCPUProf] = set.CPUProfEBPF
	}
	if set.OffCPUEBPF != nil {
		resolvers[serve.StackSourceOffCPU] = set.OffCPUEBPF
	}
	return serve.CombineStackResolvers(resolvers)
}

// runTUI drives the interactive program to completion: it builds the model
// (which starts its own collectors unless cfg.Feed hands it a running set),
// runs it, and then releases what the model owns and writes the --export
// snapshot.
func runTUI(cfg tui.Config) {
	// Resolve the terminal color profile once and pin it. Otherwise lipgloss
	// re-resolves it lazily and each styled segment re-probes the profile when
	// converting the 24-bit palette to ANSI — wasteful on the render hot path.
	lipgloss.SetColorProfile(lipgloss.ColorProfile())

	m := tui.NewModel(cfg)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion())

	finalModel, err := p.Run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		os.Exit(1)
	}

	// Cleanup + final snapshot in --export mode
	if fm, ok := finalModel.(tui.Model); ok {
		fm.Close()
		if cfg.Export {
			if path, err := tui.SaveSnapshot(fm); err == nil {
				fmt.Fprintf(os.Stderr, "final snapshot saved: %s\n", path)
			} else {
				fmt.Fprintf(os.Stderr, "warning: final snapshot failed: %v\n", err)
			}
		}
	}
}

// checkTargetFlags validates how the target was named. --cgroup (#94) is not a
// drop-in alternative to --pid: the filter runs in the kernel, so it needs
// eBPF, and it names a set of processes, which the TUI has nowhere to put — its
// header, thread table and fd list are all one process's. Rejecting those
// combinations here beats a TUI that renders an empty shell. capture is --for
// (#156): it takes either kind of target, since a report has room for a subtree,
// but it must name one. mcpMode (#187) names its targets per tool call, and
// checkMCPFlags has already refused --pid and --cgroup beside it.
func checkTargetFlags(pid int, cgroupSpec, serveAddr string, noEBPF, withTUI, capture, mcpMode bool) error {
	if mcpMode {
		return nil
	}
	if cgroupSpec == "" {
		if pid < 0 {
			return fmt.Errorf("--pid %d is not a valid PID", pid)
		}
		if pid > 0 {
			return nil
		}
		if capture {
			return errors.New("--for needs a target: --pid or --cgroup")
		}
		// No target named at all. With --serve that is the on-demand mode
		// (#72): subscribers name the pid, and each target's collectors live
		// only as long as someone is watching it. Without --serve there is
		// nothing to show.
		switch {
		case serveAddr == "":
			return errors.New("--pid is required (or --cgroup/--serve with no --pid, where subscribers pick the target)")
		case withTUI:
			return errors.New("--tui needs a target: with no --pid the target is chosen per subscriber, and the TUI shows one process")
		}
		return nil
	}

	switch {
	case pid != 0:
		return errors.New("--cgroup and --pid name different targets — pass one")
	case capture && noEBPF:
		return errors.New("--cgroup needs eBPF (the subtree filter runs in the kernel) — it cannot work with --no-ebpf")
	case capture:
		return nil
	case serveAddr == "":
		return errors.New("--cgroup requires --serve: a cgroup subtree is a set of processes, and the TUI shows one")
	case withTUI:
		return errors.New("--cgroup cannot be shown in the TUI: a cgroup subtree is a set of processes, and the TUI shows one")
	case noEBPF:
		return errors.New("--cgroup needs eBPF (the subtree filter runs in the kernel) — it cannot work with --no-ebpf")
	}
	return nil
}

// checkPIDExists verifies the target process exists before anything starts.
// Without this, a nonexistent PID silently fails every collector and the TUI
// falls back to simulated data — plausible-looking numbers for a process that
// isn't there (#90). kill(pid, 0) delivers no signal, it only performs the
// existence/permission check; same semantics on Linux and macOS.
func checkPIDExists(pid int) error {
	err := syscall.Kill(pid, 0)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.ESRCH):
		return fmt.Errorf("process %d does not exist", pid)
	case errors.Is(err, syscall.EPERM):
		// EPERM means the process exists but belongs to another user.
		// Collectors will degrade (macOS libproc needs same-euid), so warn
		// rather than fail: partial data for a real process is still useful.
		fmt.Fprintf(os.Stderr, "[ptop] warning: process %d is owned by another user — data may be limited or unavailable\n", pid)
		// "Limited" understates it on Linux without CAP_SYS_PTRACE: pid-mode
		// targeting stats /proc/<pid>/ns/pid, which is a ptrace-mode read, so
		// EVERY eBPF collector fails to resolve its filter — not just the ones
		// that read the target's maps (#117). Measured on 7.0.0 with every other
		// capability granted: nine of twelve down against a root-owned target,
		// all twelve up against a uid-matched one.
		if caps := bpf.GetCapStatus(); bpf.Available && !caps.IsRoot && !caps.HasSysPtrace {
			fmt.Fprintln(os.Stderr, "       Without CAP_SYS_PTRACE that means every eBPF collector, not some of them:")
			fmt.Fprintln(os.Stderr, "       pid-mode targeting stats /proc/<pid>/ns/pid, which is a ptrace-mode read.")
			fmt.Fprintln(os.Stderr, "       Run `ptop --caps`, or add cap_sys_ptrace to the grant.")
		}
		return nil
	default:
		return fmt.Errorf("cannot check process %d: %w", pid, err)
	}
}

// runServe builds the collector feed and streams it over gRPC until SIGINT/
// SIGTERM. The feed's lifecycle is owned here: serve.Run only stops the server,
// so we stop the collectors after it returns. opts carries the transport
// security and, with --export, the event-level JSONL path (distinct from the
// TUI's state-snapshot ptop-export-*.jsonl).
//
// tuiCfg (--tui, #71) makes the TUI a second consumer of the same bus: one set
// of collectors, watched live and streamed at once. The TUI then runs in the
// foreground and quitting it shuts the server down; without it this is headless
// as before.
func runServe(addr string, target serve.Target, base collector.SetConfig, opts serve.Options, tuiCfg *tui.Config) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	cfg := base
	cfg.PID, cfg.Cgroup = target.PID, target.CgroupPath
	feed := collector.StartFeed(ctx, cfg)
	defer feed.Stop()
	set := feed.Set

	resolver := stackResolverFor(set)

	if tuiCfg == nil {
		if err := serve.Run(ctx, addr, target, feed, resolver, opts); err != nil {
			feed.Stop() // os.Exit skips the defer
			fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// --serve --tui. The server goes to the background, but only after it is
	// actually up: opts.Ready closes once the endpoint is bound, so a bad
	// address or certificate is reported here instead of behind a TUI that
	// looks fine while nothing is being served.
	ready := make(chan struct{})
	opts.Ready = ready
	srvErr := make(chan error, 1)
	go func() { srvErr <- serve.Run(ctx, addr, target, feed, resolver, opts) }()

	select {
	case <-ready:
	case err := <-srvErr:
		feed.Stop()
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		os.Exit(1)
	}

	tuiCfg.Feed = feed
	runTUI(*tuiCfg)

	// The TUI is the foreground process here: quitting it stops the server and
	// releases the collectors both were reading.
	cancel()
	if err := <-srvErr; err != nil {
		feed.Stop()
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// fixedTarget is the target named on the command line. A cgroup is resolved
// once, up front: a bad spec or an ambiguous container id fails before any
// tracer loads, and the operator sees which cgroup an id actually matched.
func fixedTarget(pid int, cgroupSpec string) serve.Target {
	if cgroupSpec == "" {
		return serve.TargetPID(pid)
	}
	path, id, err := bpf.ResolveCgroupSpec(cgroupSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: --cgroup %s: %v\n", cgroupSpec, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "[ptop] targeting cgroup %s (id %d)\n", path, id)
	return serve.TargetCgroup(path, id)
}

// checkCaptureFlags validates --for and the flags that only mean something
// with it. given names the flags set on the command line.
func checkCaptureFlags(forDur time.Duration, top int, probes, disableSpec, serveAddr string, withTUI, tlsCapture bool, given map[string]bool) error {
	if forDur == 0 {
		for _, f := range []string{"top", "probes"} {
			if given[f] {
				return fmt.Errorf("--%s goes with --for", f)
			}
		}
		return nil
	}
	switch {
	case forDur < serve.MinCaptureWindow || forDur > serve.MaxCaptureWindow:
		return fmt.Errorf("--for %v: a window runs from %v to %v", forDur, serve.MinCaptureWindow, serve.MaxCaptureWindow)
	case top < 1 || top > report.MaxTopN:
		return fmt.Errorf("--top %d: from 1 to %d", top, report.MaxTopN)
	case serveAddr != "":
		return errors.New("--for runs one capture and exits; it cannot also --serve")
	case withTUI:
		return errors.New("--for prints a report, not the TUI")
	case tlsCapture:
		return errors.New("--for refuses --tls and --tls-bytes: a report never carries the target's TLS traffic")
	case probes != "" && disableSpec != "":
		return errors.New("--probes and --disable both choose what runs; pass one")
	}
	return nil
}

// checkTLSClassifyFlags validates --tls-classify (#216). It is the TLS
// probe in another mode, so it does not go with --tls, which would emit the
// payloads it exists not to. In a --for window the probe must be one that
// runs: named by --probes when that names any, and not --disable'd.
func checkTLSClassifyFlags(classify, tlsCapture, capture bool, probes string, disable map[string]bool) error {
	if !classify {
		return nil
	}
	switch {
	case tlsCapture:
		return errors.New("--tls-classify counts what --tls and --tls-bytes would emit: pass one")
	case disable[collector.SubsystemTLS]:
		return errors.New("--tls-classify runs the tls probe, which --disable switches off")
	}
	if capture && probes != "" {
		only, err := collector.ParseOnly(probes)
		if err == nil && only[collector.SubsystemTLS] {
			return errors.New("--tls-classify runs the tls probe: name it in --probes")
		}
	}
	return nil
}

// Exit codes of --for (#156). Every one of them but a usage error (2) and a
// failure before the window opened (1) comes with a report on stdout.
const (
	exitMeasured     = 0   // the window ran its course; absent axes are in the probe set
	exitTargetExited = 3   // the target exited first; the report covers what was seen
	exitNoProbe      = 4   // nothing attached; the report's probe set says why
	exitInterrupted  = 130 // SIGINT or SIGTERM, 128 + SIGINT as a shell reports it
)

// captureExitCode says how a window went, so an agent can branch without
// parsing the report.
func captureExitCode(r *pb.CaptureReport) int {
	switch {
	case !serve.ProbesActive(r):
		return exitNoProbe
	case r.GetWindow().GetEnd() == pb.WindowEnd_WINDOW_END_TARGET_EXITED:
		return exitTargetExited
	case r.GetWindow().GetEnd() == pb.WindowEnd_WINDOW_END_INTERRUPTED:
		return exitInterrupted
	}
	return exitMeasured
}

// mcpRefuses are the flags that mean nothing under --mcp: the agent names the
// target and the window in each call, ptop is no server and no TUI there, and a
// report never carries TLS traffic. Not even --tls-classify's counts (#216): an
// agent's capture is a narrower grant than an operator's.
var mcpRefuses = []string{
	"pid", "cgroup", "for", "probes", "top", "export", "tls", "tls-bytes", "tls-classify", "fps",
	"serve", "tui", "serve-max-targets", "serve-tls-cert", "serve-tls-key", "serve-tls-client-ca", "serve-insecure",
}

// checkMCPFlags validates --mcp (#187) and the flags that only mean something
// with it. The scope itself is checked by mcp.ParseScope.
func checkMCPFlags(mcpMode bool, given map[string]bool) error {
	if !mcpMode {
		for _, f := range []string{"mcp-allow-uid", "mcp-allow-cgroup", "mcp-allow-any"} {
			if given[f] {
				return fmt.Errorf("--%s goes with --mcp", f)
			}
		}
		return nil
	}
	for _, f := range mcpRefuses {
		if given[f] {
			return fmt.Errorf("--%s does not go with --mcp: the agent names the target and the window in each capture call", f)
		}
	}
	return nil
}

// runMCP serves the capture to an agent over stdio (#187) until the client
// closes stdin or ptop is told to stop. proto is the real stdout, which
// mcp.TakeStdout reserved for the protocol.
func runMCP(proto *os.File, base collector.SetConfig, scope mcp.Scope, budgetGiven bool) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := mcp.Config{
		Base: base, BudgetGiven: budgetGiven, Scope: scope, Build: buildIdentity(),
		StartFeed: func(ctx context.Context, cfg collector.SetConfig) (*collector.Feed, serve.StackResolver) {
			feed := collector.StartFeed(ctx, cfg)
			return feed, stackResolverFor(feed.Set)
		},
	}
	fmt.Fprintf(os.Stderr, "[ptop] MCP on stdio; this server captures %s\n", scope)
	if err := mcp.Run(ctx, cfg, os.Stdin, proto); err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		os.Exit(1)
	}
}

// reportJSON prints a report. EmitDefaultValues because a zero in a report is
// a measurement: without it protojson drops every zero, and a section that
// counted no signals reads as one that did not count.
var reportJSON = protojson.MarshalOptions{Multiline: true, Indent: "  ", EmitDefaultValues: true}

// runCapture is --for (#156): start the probes, run one window once they have
// attached, print the report on stdout and exit with what the window says.
// Nothing else writes to stdout.
func runCapture(target serve.Target, base collector.SetConfig, opts serve.CaptureOptions) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg := base
	cfg.PID, cfg.Cgroup = target.PID, target.CgroupPath
	cfg.ListCap = opts.ListCap
	feed := collector.StartFeed(ctx, cfg)
	if !target.IsCgroup() {
		opts.Exited = serve.WatchPID(ctx, target.PID)
	}
	r, err := serve.Capture(ctx, target, feed, stackResolverFor(feed.Set), opts)
	feed.Stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		os.Exit(1)
	}
	out, err := reportJSON.Marshal(r)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: report: %v\n", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: writing the report: %v\n", err)
		os.Exit(1)
	}
	os.Exit(captureExitCode(r))
}

// Exit codes of `ptop -- <command>` (#226). Once the command ran, ptop exits
// as it did (exitLike). These are for a command that never ran, and follow the
// shell and env(1): 127 not found, 126 not executable, 125 ptop's own failure.
const (
	exitPtopFailed           = 125
	exitCommandNotExecutable = 126
	exitCommandNotFound      = 127
)

// commandArgs returns the command after `--`, or nil when there is none. The
// flag package stops at the first argument that is not a flag, so a stray word
// would otherwise be taken for a command; it has to follow `--`.
func commandArgs(raw, rest []string) ([]string, error) {
	if len(rest) == 0 {
		return nil, nil
	}
	if i := len(raw) - len(rest) - 1; i >= 0 && raw[i] == "--" {
		return rest, nil
	}
	return nil, fmt.Errorf("unexpected argument %q: a command to observe follows --, as in ptop --report report.json -- make -j8", rest[0])
}

// checkCommandFlags validates `ptop [flags] -- <command>` (#226). The command
// is the target, so nothing else may name one, and its stdout is its own, so
// the report needs a file.
func checkCommandFlags(command bool, reportPath string, export bool, startup time.Duration, given map[string]bool) error {
	if !command {
		if given["startup-window"] {
			return errors.New("--startup-window goes with -- <command>: only a command ptop runs has a start to follow")
		}
		if reportPath != "" {
			return errors.New("--report goes with -- <command>; --for prints its report on stdout")
		}
		return nil
	}
	for _, f := range []string{"pid", "cgroup", "for", "serve", "tui", "mcp", "no-ebpf", "tls", "tls-bytes", "tls-classify", "fps",
		"serve-tls-cert", "serve-tls-key", "serve-tls-client-ca", "serve-insecure", "serve-max-targets"} {
		if given[f] {
			return fmt.Errorf("--%s does not go with -- <command>: the command and what it starts are the target, and the report goes to --report", f)
		}
	}
	if reportPath == "" && !export {
		return errors.New("-- <command> needs somewhere to put what it sees: --report <file> (the command's stdout is its own), or --export for the raw events")
	}
	if startup <= 0 || startup > collector.StartupMaxWindow {
		return fmt.Errorf("--startup-window %v: more than 0 and at most %v", startup, collector.StartupMaxWindow)
	}
	if given["probes"] && given["disable"] {
		return errors.New("--probes and --disable both choose what runs; pass one")
	}
	return nil
}

// runCommand runs `ptop -- <command>` and exits as the command did.
func runCommand(args []string, base collector.SetConfig, opts serve.CaptureOptions, reportPath string) {
	if opts.TopN < 1 || opts.TopN > report.MaxTopN {
		fmt.Fprintf(os.Stderr, "ptop: --top %d: from 1 to %d\n", opts.TopN, report.MaxTopN)
		os.Exit(exitPtopFailed)
	}
	// The report file is opened first: a path ptop cannot write is found
	// before the command runs, not after a forty-minute build.
	var out *os.File
	if reportPath != "" {
		var err error
		if out, err = os.OpenFile(reportPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "ptop: --report: %v\n", err)
			os.Exit(exitPtopFailed)
		}
	}

	// Every signal ptop would act on goes to RunCommand instead, which
	// passes on what the command would not otherwise get.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)

	run, err := serve.RunCommand(context.Background(), serve.CommandOptions{
		Args: args, Set: base, Capture: opts, Signals: sigs,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ptop: %v\n", err)
		if out != nil {
			_ = out.Close()
			_ = os.Remove(reportPath)
		}
		switch {
		case errors.Is(err, serve.ErrCommandNotFound):
			os.Exit(exitCommandNotFound)
		case errors.Is(err, serve.ErrCommandNotExecutable):
			os.Exit(exitCommandNotExecutable)
		case errors.Is(err, serve.ErrInterrupted):
			os.Exit(exitInterrupted)
		}
		os.Exit(exitPtopFailed)
	}
	if run.CgroupLeft {
		fmt.Fprintf(os.Stderr, "[ptop] %d processes outlived the command and still run in %s, which is left in place\n",
			run.Report.GetCommand().GetOutlived(), run.Cgroup)
	} else if n := run.Report.GetCommand().GetOutlived(); n > 0 && run.Cgroup == "" {
		fmt.Fprintf(os.Stderr, "[ptop] %d processes outlived the command and still run, unobserved from now on\n", n)
	}
	// A report that cannot be written is said, and the command's status
	// still stands: an observer's failure is not the build's.
	if out != nil {
		b, err := reportJSON.Marshal(run.Report)
		if err == nil {
			_, err = out.Write(append(b, '\n'))
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "ptop: writing the report: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "[ptop] report written to %s\n", reportPath)
		}
	}
	exitLike(run.State)
}
