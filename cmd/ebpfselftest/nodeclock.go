//go:build linux && ebpf

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── nodeclock: the wall clock is set under a recorder (#239) ──────────────
//
// The machine's clock is set back by a tenth of a second, and forwards again.
// Programs run before, between and after, and each has to be in the dumps, at
// the time the clock read when it ran. The kernel matrix sets the clock of its
// VMs on by an hour, past the age of what the ring holds.

const nodeClockStep = 100 * time.Millisecond

// stepClock adds to the machine's clock.
func stepClock(by time.Duration) error {
	sec := by / time.Second
	if by%time.Second < 0 { // the fraction is not signed
		sec--
	}
	_, err := unix.Adjtimex(&unix.Timex{Modes: unix.ADJ_SETOFFSET | unix.ADJ_NANO, Time: unix.Timeval{Sec: int64(sec), Usec: int64(by - sec*time.Second)}})
	return err
}

func checkNodeClock(g *grader, _ int) {
	const axis = "nodeclock"
	dir, err := os.MkdirTemp("", "ptop-selftest-nodeclock-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	truePath, err := exec.LookPath("true")
	if err != nil {
		g.broken(axis, "true(1)", err)
		return
	}
	bin, err := os.ReadFile(truePath)
	if err != nil {
		g.broken(axis, "true(1)", err)
		return
	}
	rec, err := node.Start(node.Options{Budget: noBudget})
	if err != nil {
		g.broken(axis, "start the recorder", err)
		return
	}
	defer rec.Close()

	type ran struct{ from, to time.Time }
	plants := map[string]ran{}
	run := func(name string) bool {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, bin, 0o755); err != nil {
			g.broken(axis, "a program", err)
			return false
		}
		from := time.Now()
		if err := exec.Command(path).Run(); err != nil {
			g.broken(axis, "a program", err)
			return false
		}
		plants[name] = ran{from.Round(0), time.Now().Round(0)}
		return true
	}
	// held is when each program ran, as a dump has it.
	held := func(req *pb.DumpRequest) (*pb.DumpHeader, map[string]time.Time) {
		h, events, err := nodeDump(rec, req)
		if err != nil {
			g.broken(axis, "a dump", err)
			return nil, nil
		}
		at := map[string]time.Time{}
		for _, e := range events {
			if p := e.GetExec().GetPath(); filepath.Dir(p) == dir {
				at[filepath.Base(p)] = e.Time.AsTime()
			}
		}
		return h, at
	}
	say := func(h *pb.DumpHeader, at map[string]time.Time) string {
		s := fmt.Sprintf("complete %v", h.Complete)
		for name, p := range plants {
			if t, ok := at[name]; ok {
				s += fmt.Sprintf(", %s %v after its start", name, t.Sub(p.from).Round(time.Microsecond))
			} else {
				s += ", no " + name
			}
		}
		return s
	}
	timed := func(at map[string]time.Time, names ...string) bool {
		for _, n := range names {
			// A stamp is the recorder's reading of two clocks: 1ms is ample.
			if t, ok := at[n]; !ok || t.Before(plants[n].from.Add(-time.Millisecond)) || t.After(plants[n].to.Add(time.Millisecond)) {
				return false
			}
		}
		return true
	}

	if !run("before") {
		return
	}
	if h, _ := held(&pb.DumpRequest{}); h == nil { // it is in the ring
		return
	}
	if err := stepClock(-nodeClockStep); err != nil {
		g.broken(axis, "set the clock back", err)
		return
	}
	back := true
	restore := func() error {
		if !back {
			return nil
		}
		back = false
		return stepClock(nodeClockStep)
	}
	defer func() {
		if err := restore(); err != nil {
			g.broken(axis, "set the clock forwards again", err)
		}
	}()
	h, at := held(&pb.DumpRequest{})
	if h == nil {
		return
	}
	g.check(axis, "a program that ran just before the clock was set back is in the dump, at its time",
		h.Complete && timed(at, "before"), "whole, with it", say(h, at))

	time.Sleep(20 * time.Millisecond) // for the kernel's notice of the step
	if !run("between") {
		return
	}
	time.Sleep(nodeClockStep + 50*time.Millisecond) // the clock reads new times again
	if !run("late") {
		return
	}
	// No dump since: only the kernel's notice says when the clock was set.
	if err := restore(); err != nil {
		g.broken(axis, "set the clock forwards again", err)
		return
	}
	time.Sleep(20 * time.Millisecond)
	if !run("after") {
		return
	}
	if h, at = held(&pb.DumpRequest{}); h == nil {
		return
	}
	g.check(axis, "each program is at the time the clock read when it ran",
		h.Complete && timed(at, "before", "between", "late", "after"), "whole, with the four", say(h, at))

	w := plants["late"]
	if h, at = held(&pb.DumpRequest{From: timestamppb.New(w.from), To: timestamppb.New(w.to)}); h == nil {
		return
	}
	g.check(axis, "a window by the times the clock read then holds what ran in it, and no more",
		h.Complete && len(at) == 1 && timed(at, "late"), "whole, with late alone", say(h, at))

	s, err := rec.Summarize(context.Background(), &pb.SummarizeRequest{})
	if err != nil {
		g.broken(axis, "a summary", err)
		return
	}
	n := hostCount(s, pb.NodeHostEventClass_NODE_HOST_EVENT_CLASS_CLOCK_STEP)
	self, _ := os.ReadFile("/proc/self/comm")
	of := func(by time.Duration) bool {
		return slices.ContainsFunc(n.Rows, func(r *pb.NodeHostEventRow) bool {
			return r.Count == 1 && r.Event.Command == strings.TrimSpace(string(self)) && (time.Duration(r.Event.StepNs)-by).Abs() < time.Millisecond
		})
	}
	g.check(axis, "each step is told, with its size and the command that made it", n.GetCount() == 2 && of(-nodeClockStep) && of(nodeClockStep),
		fmt.Sprintf("%v and %v by %s", -nodeClockStep, nodeClockStep, strings.TrimSpace(string(self))), hostSay(n))
}
