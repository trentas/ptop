package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// A trigger's capture is `ptop --for` in a process of its own (#235): its
// memory is gone with it, its cost can be told from the recorder's, and it can
// be ended.

const (
	// What a capture takes, until one has been measured: 0.83s of CPU and 75
	// MiB over 30s with the default probes (arm64), and its programs.
	captureStart  = 300 * time.Millisecond // of CPU, to attach
	captureShare  = 4.0                    // % of a core, from then on
	captureMemory = 90 << 20
	// maxReport bounds the JSON a capture may print.
	maxReport = 16 << 20
)

// capture is the one running.
type capture struct {
	pid      int // 0 until it has started
	stop     context.CancelFunc
	overrun  bool // stopped for the budget
	programs time.Duration
	cpu      time.Duration
	rss      uint64 // at the last reading
	peak     uint64 // of the readings
	began    time.Time
}

// captured is what captures have cost, the running one's part included.
type captured struct {
	cpu, programs time.Duration
	rss           uint64
}

// room is what the governor last left. Under Recorder.mu.
type room struct {
	level int
	free  float64 // % of a core × seconds, before something is shed
	pct   float64 // the average of the last readings
	known bool
}

// fits says whether a capture of so long stays within the budget, or why not.
func (r *Recorder) fits(d time.Duration) (string, bool) {
	b := r.opts.Budget
	free, pct := b.MaxCPUPct*(burstReadings*b.Every).Seconds(), 0.0
	if r.room.known {
		free, pct = r.room.free, r.room.pct
	}
	share := max(captureShare, r.captureShare)
	start := 100 * captureStart.Seconds()
	if need := max(start, start+(share+pct-b.MaxCPUPct)*d.Seconds()); r.room.level > 0 || need > free {
		return fmt.Sprintf("node mode takes %.1f%% of a core now, and a capture about %.1f%% more for %v: over the budget of %g%%",
			pct, share, d, b.MaxCPUPct), false
	}
	if need := r.usage.memory + max(captureMemory, r.captureRSS); need > b.MaxMemoryBytes {
		return fmt.Sprintf("with a capture's, about %d MiB of memory: over the budget of %d MiB", need>>20, b.MaxMemoryBytes>>20), false
	}
	return "", true
}

// startCapture begins f's capture, or says why there is none. The caller holds
// mu.
func (r *Recorder) startCapture(f *fire) {
	ask := f.a.t.Capture
	switch f.event.Kind {
	case pb.NodeEventKind_NODE_EVENT_KIND_EXIT, pb.NodeEventKind_NODE_EVENT_KIND_OOM_KILL:
		if ask != nil {
			f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_PROCESS_GONE
			f.detail = "the process has ended: the window is the evidence"
			return
		}
	}
	if ask == nil {
		f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_NOT_ASKED
		return
	}
	if r.capturing != nil {
		f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUSY, "another fire's capture is running"
		return
	}
	d := time.Duration(ask.Seconds) * time.Second
	if why, ok := r.fits(d); !ok {
		f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_BUDGET, why
		return
	}
	target, err := captureTarget(f.event, r.clock.base)
	if err != nil {
		f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_FAILED, err.Error()
		if errors.Is(err, errProcessGone) {
			f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_PROCESS_GONE
		}
		return
	}
	f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_RUNNING
	ctx, cancel := context.WithCancel(context.Background())
	c := &capture{stop: cancel, began: time.Now()}
	r.capturing = c
	args := append(target, "--for", d.String(), "--probes", strings.Join(ask.Probes, ","))
	r.wg.Add(2)
	go func() { // ptop's own end
		defer r.wg.Done()
		select {
		case <-r.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	go func() {
		defer r.wg.Done()
		defer cancel()
		report, err := r.runCapture(ctx, c, args)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.capturing = nil
		f.report = report
		switch {
		case report == nil:
			f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_FAILED, err.Error()
			if _, gone := captureTarget(f.event, r.clock.base); errors.Is(gone, errProcessGone) {
				f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_SKIPPED_PROCESS_GONE
			}
		case c.overrun:
			f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_STOPPED_BUDGET, "it cost more than the budget had left"
		default:
			f.capture = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_DONE
			if err != nil {
				f.capture, f.detail = pb.NodeCaptureOutcome_NODE_CAPTURE_OUTCOME_FAILED, err.Error()
			}
		}
		r.fitKept()
		r.tell()
	}()
}

var errProcessGone = errors.New("the process has ended")

// captureTarget names what a capture is of: the event's process, or its cgroup
// where the event has none. boot is the machine's, on the event's time.
func captureTarget(ev *pb.NodeEvent, boot time.Time) ([]string, error) {
	if pid := ev.GetProcess().GetPid(); pid != 0 {
		if err := sameProcess(pid, ev.Time.AsTime().Sub(boot)); err != nil {
			return nil, err
		}
		return []string{"--pid", strconv.Itoa(int(pid))}, nil
	}
	if p := ev.Owner.CgroupPath; p != "" && p != "/" {
		return []string{"--cgroup", p}, nil
	}
	return nil, errors.New("the event names no process, and no cgroup to capture")
}

// runCapture runs ptop on a target and reads its report.
func (r *Recorder) runCapture(ctx context.Context, c *capture, args []string) (*pb.CaptureReport, error) {
	argv := append(r.opts.CaptureCommand[1:len(r.opts.CaptureCommand):len(r.opts.CaptureCommand)], args...)
	cmd := exec.CommandContext(ctx, r.opts.CaptureCommand[0], argv...)
	var out, errs limited
	out.max, errs.max = maxReport, 64<<10
	cmd.Stdout, cmd.Stderr = &out, &errs
	// Ended early it still prints what it saw.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	// The programs' time is known only while the kernel takes it.
	if timing, err := bpf.CountRunTime(); err == nil {
		defer timing.Close()
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the capture did not start: %w", err)
	}
	r.mu.Lock()
	c.pid = cmd.Process.Pid
	r.mu.Unlock()
	err := cmd.Wait()
	r.mu.Lock()
	c.pid = 0
	if s := cmd.ProcessState; s != nil {
		c.cpu = max(c.cpu, s.UserTime()+s.SystemTime())
		if ran := time.Since(c.began); ran > 5*time.Second {
			r.captureShare = 100 * float64(max(0, c.cpu-captureStart)+c.programs) / float64(ran)
		}
	}
	// Not rusage's peak: the kernel starts a child's at its parent's.
	r.captureRSS = max(r.captureRSS, c.peak)
	r.captured.cpu += c.cpu
	r.captured.programs += c.programs
	r.mu.Unlock()

	report := &pb.CaptureReport{}
	if out.over || protojson.Unmarshal(out.Bytes(), report) != nil || out.Len() == 0 {
		if err == nil {
			err = errors.New("its report could not be read")
		}
		return nil, fmt.Errorf("the capture failed: %w: %s", err, lastLine(errs.String()))
	}
	// 3: the target ended first, which the report says. 130: it was stopped.
	if s := cmd.ProcessState.ExitCode(); s == 4 {
		return report, errors.New("no probe of the capture attached: its report says why")
	}
	return report, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// captureSpent is what captures have cost so far. The caller holds mu.
func (r *Recorder) captureSpent() captured {
	s := r.captured
	c := r.capturing
	if c == nil {
		return s
	}
	if c.pid != 0 {
		if cpu, rss, ok := processCost(c.pid); ok {
			c.cpu, c.rss, c.peak = max(c.cpu, cpu), rss, max(c.peak, rss)
		}
		c.programs = max(c.programs, bpf.ProgramTime(c.pid))
		s.cpu, s.programs, s.rss = s.cpu+c.cpu, s.programs+c.programs, c.rss
	}
	return s
}

// spareForCapture ends a running capture, so that the budget sheds nothing of
// the recording for it. The caller holds mu.
func (r *Recorder) spareForCapture() bool {
	c := r.capturing
	if c == nil || c.overrun {
		drop := r.dbOpen > 0 && !r.dbDrop
		r.dbDrop = r.dbDrop || drop
		return drop || r.startups.spare() || r.interference.spare() || r.credentials.spare()
	}
	c.overrun = true
	c.stop()
	return true
}

// limited keeps what is written to it up to a bound.
type limited struct {
	bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.Len()+len(p) > l.max {
		l.over = true
		return len(p), nil
	}
	return l.Buffer.Write(p)
}

var _ io.Writer = (*limited)(nil)
