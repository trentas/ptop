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
)

// nodeOnly go with --node, and nodeTakes are the others that do. Every other
// flag chooses a target, or how one is shown, and node mode has none.
var (
	nodeOnly  = []string{"events", "node-ring-bytes", "node-ring-age"}
	nodeTakes = map[string]bool{
		"node": true, "serve": true, "serve-tls-cert": true, "serve-tls-key": true,
		"serve-tls-client-ca": true, "serve-insecure": true, "pprof": true,
	}
)

func checkNodeFlags(nodeMode bool, serveAddr, events string, ringBytes int, ringAge time.Duration, given map[string]bool) error {
	for _, f := range nodeOnly {
		if given[f] && !nodeMode {
			return fmt.Errorf("--%s goes with --node", f)
		}
	}
	if !nodeMode {
		return nil
	}
	for f := range given {
		if !nodeTakes[f] && !slices.Contains(nodeOnly, f) {
			return fmt.Errorf("--%s does not go with --node: it records every process, and shows none", f)
		}
	}
	if serveAddr == "" {
		return errors.New("--node needs --serve: the recording is sent only to a client that asks for it")
	}
	if ringBytes < node.MinRingBytes {
		return fmt.Errorf("--node-ring-bytes must be at least %d", node.MinRingBytes)
	}
	if ringAge < time.Second {
		return errors.New("--node-ring-age must be at least 1s")
	}
	return node.CheckClasses(events)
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
