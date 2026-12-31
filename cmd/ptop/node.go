package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"syscall"
	"time"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
)

// nodeOnly go with --node, and nodeTakes are the others that do. Every other
// flag chooses a target, or how one is shown, and node mode has none.
var (
	nodeOnly  = []string{"events", "node-ring-bytes", "node-failure-ring-bytes", "node-ring-age", "node-max-cpu", "node-max-memory", "node-max-triggers", "dry-run"}
	nodeTakes = map[string]bool{
		"node": true, "serve": true, "serve-tls-cert": true, "serve-tls-key": true,
		"serve-tls-client-ca": true, "serve-insecure": true, "pprof": true, "startup-window": true,
	}
)

// nodeFlags is what --node was given.
type nodeFlags struct {
	on               bool
	events           string
	ringBytes        int // the security core's
	failureRingBytes int
	ringAge          time.Duration
	maxCPU           float64 // % of one core
	maxMemory        int     // MiB
	maxTriggers      int
	startupWindow    time.Duration
	dryRun           bool
}

// options are the flags', which checkNodeFlags has accepted.
func (f nodeFlags) options() node.Options {
	watch, _ := node.ParseClasses(f.events)
	triggers := f.maxTriggers
	if triggers == 0 {
		triggers = -1 // none; 0 is the default's
	}
	return node.Options{
		MaxTriggers: triggers, StartupWindow: f.startupWindow,
		Watch: watch, RingBytes: f.ringBytes, FailureRingBytes: f.failureRingBytes, RingAge: f.ringAge,
		Budget: node.Budget{MaxCPUPct: f.maxCPU, MaxMemoryBytes: uint64(f.maxMemory) << 20},
	}
}

func checkNodeFlags(n nodeFlags, serveAddr string, given map[string]bool) error {
	for _, f := range nodeOnly {
		if given[f] && !n.on {
			return fmt.Errorf("--%s goes with --node", f)
		}
	}
	if !n.on {
		return nil
	}
	for f := range given {
		if !nodeTakes[f] && !slices.Contains(nodeOnly, f) {
			return fmt.Errorf("--%s does not go with --node: it records every process, and shows none", f)
		}
	}
	if serveAddr == "" && !n.dryRun {
		return errors.New("--node needs --serve: the recording is sent only to a client that asks for it")
	}
	if _, err := node.ParseClasses(n.events); err != nil {
		return fmt.Errorf("--events: %w", err)
	}
	if n.ringBytes < node.MinRingBytes || n.failureRingBytes < node.MinRingBytes {
		return fmt.Errorf("--node-ring-bytes and --node-failure-ring-bytes must be at least %d", node.MinRingBytes)
	}
	if n.ringAge < time.Second {
		return errors.New("--node-ring-age must be at least 1s")
	}
	if n.maxCPU <= 0 || n.maxMemory <= 0 {
		return errors.New("--node-max-cpu and --node-max-memory must be above 0: node mode always has a budget")
	}
	if n.startupWindow <= 0 || n.startupWindow > collector.StartupMaxWindow {
		return fmt.Errorf("--startup-window %v: more than 0 and at most %v", n.startupWindow, collector.StartupMaxWindow)
	}
	if n.maxTriggers < 0 {
		return errors.New("--node-max-triggers must be 0 or more")
	}
	if err := node.CheckMemory(n.options().TotalRingBytes(), uint64(n.maxMemory)<<20); err != nil {
		return fmt.Errorf("%w: lower --node-ring-bytes or --node-failure-ring-bytes, or raise --node-max-memory", err)
	}
	return nil
}

// runNode records the machine until SIGINT or SIGTERM (#214).
func runNode(addr string, ring node.Options, opts serve.Options) {
	if !bpf.Available {
		fmt.Fprintln(os.Stderr, "error: --node needs eBPF, which this build does not have (`make build-ebpf`, on Linux)")
		os.Exit(1)
	}
	if diag := bpf.GetCapStatus().Diagnose(); diag != "" {
		fmt.Fprintf(os.Stderr, "error: eBPF not available\n\n%s", diag)
		os.Exit(1)
	}
	// The ring is most of the heap, and holds no pointers: collecting often is
	// cheap, and the default would let garbage take as much again as the ring.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(20)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve.RunNode(ctx, addr, ring, opts); err != nil {
		fmt.Fprintf(os.Stderr, "fatal error: %v\n", err)
		stop()
		os.Exit(1)
	}
}

// startPprof serves /debug/pprof on addr, for inspecting ptop itself (dev
// tool, opt-in). It exposes process internals, so prefer a loopback addr.
func startPprof(addr string) {
	if addr == "" {
		return
	}
	fmt.Fprintf(os.Stderr, "[ptop] pprof listening on http://%s/debug/pprof/\n", addr)
	go func() {
		srv := &http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second}
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[ptop] pprof server error: %v\n", err)
		}
	}()
}
