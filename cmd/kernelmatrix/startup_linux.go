//go:build linux && ebpf

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/kernelmatrix"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
)

// A start (#243) is a command's, and every other row's target is running
// already. So its row runs one, as `ptop -- <command>` does: it asks the
// resolver, connects to the peer, sleeps, and listens for a client of this
// process's. The event is seen when the document has all of them.

const (
	startupRow = collector.SubsystemStartup
	startupNap = 50 * time.Millisecond
)

func runStartupCase(peer string, wait time.Duration) (kernelmatrix.Row, error) {
	row := kernelmatrix.Row{Collector: startupRow, Event: kernelmatrix.EventNotRun}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return row, err
	}
	addr := l.Addr().String()
	_ = l.Close()

	// The cpu probe beside it: RunCommand runs nothing with no probe attached,
	// and then no report says why this one is not.
	cfg := collector.SetConfig{Disable: map[string]bool{}, StartupWindow: wait}
	for _, s := range collector.SubsystemNames() {
		cfg.Disable[s] = s != startupRow && s != collector.SubsystemCPU
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if c, err := net.Dial("tcp4", addr); err == nil {
				_ = c.Close()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return row, err
	}
	defer null.Close()
	run, err := serve.RunCommand(ctx, serve.CommandOptions{
		Membership: serve.MembershipCgroup,
		Args:       []string{"/proc/self/exe", "-startupplant", peer + "," + addr},
		Set:        cfg,
		Capture:    serve.CaptureOptions{TopN: 10},
		Stdin:      null,
	})
	if err != nil {
		return row, err
	}
	if !run.State.Success() {
		return row, fmt.Errorf("the plant: %v", run.State)
	}
	for _, p := range run.Report.GetTarget().GetProbes() {
		if p.GetName() == startupRow {
			row.State = strings.ToLower(strings.TrimPrefix(p.GetState().String(), "PROBE_STATE_"))
			row.Source, row.Detail = p.GetSource(), kernelmatrix.Normalize(p.GetDetail())
		}
	}
	if row.State == "" {
		return row, errors.New("the probe set does not name it")
	}
	if row.State != string(collector.ProbeActive) && row.State != string(collector.ProbePartial) {
		return row, nil
	}

	d := run.Report.GetStartup()
	missing := map[string]bool{"exec": true, "first_dns": true, "first_connect": true, "listen": true, "first_accept": true,
		"peer": true, "nap": time.Duration(d.GetTotal().GetSleepingNs()) < startupNap, "sum": true}
	for _, m := range d.GetMilestones() {
		delete(missing, strings.ToLower(strings.TrimPrefix(m.GetKind().String(), "STARTUP_MILESTONE_KIND_")))
	}
	for _, dep := range d.GetDependencies() {
		if dep.GetAddress() == peer && dep.GetEstablished() == 1 {
			delete(missing, "peer")
		}
	}
	if !missing["nap"] {
		delete(missing, "nap")
	}
	var walls uint64
	for _, p := range d.GetPhases() {
		walls += p.GetWallNs()
	}
	if walls > 0 && walls == d.GetDurationNs() {
		delete(missing, "sum")
	}
	row.Event = kernelmatrix.EventSeen
	if len(missing) > 0 {
		row.Event = kernelmatrix.EventMissed
		fmt.Fprintf(os.Stderr, "kernelmatrix: %s: not in the document: %v: %.1500s\n", startupRow, missing, d.String())
	}
	return row, nil
}

// runStartupPlant is the command: spec is the peer's address and its own.
func runStartupPlant(spec string) error {
	peer, addr, _ := strings.Cut(spec, ",")
	q, err := net.Dial("udp4", resolverIP+":53")
	if err != nil {
		return err
	}
	if _, err := q.Write([]byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01")); err != nil {
		return err
	}
	if _, err := q.Read(make([]byte, 512)); err != nil {
		return err
	}
	c, err := net.Dial("tcp4", peer)
	if err != nil {
		return err
	}
	defer c.Close()
	ts := unix.NsecToTimespec(int64(startupNap))
	for unix.Nanosleep(&ts, &ts) == unix.EINTR {
	}
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", strconv.Quote(addr), err)
	}
	_, err = l.Accept()
	return err
}
