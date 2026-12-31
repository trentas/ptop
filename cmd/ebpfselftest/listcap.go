//go:build linux && ebpf

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── listcap: a stream's lists, as long as the caller says (#393) ───────────

//go:embed testdata/listcap.c
var listCapSource []byte

const (
	listCapLocks   = 20 // the i-th waited on i+1 times
	listCapFuncs   = 12
	listCapBlocked = 12
	listCapWaits   = listCapLocks * (listCapLocks + 1) / 2
)

// listCapStream is what one subscriber read: the handshake, and the last reading
// of each list.
type listCapStream struct {
	cap     int
	target  *pb.TargetInfo
	locks   *pb.LockSnapshot
	profile *pb.CpuProfile
	waits   *pb.Waits
	largest int // the profile's, in bytes
}

// noWaits is why this kernel has no list of the blocked threads, or "".
func (s *listCapStream) noWaits() string {
	for _, p := range s.target.GetProbes() {
		if p.GetName() == collector.SubsystemWaits && p.GetState() == pb.ProbeState_PROBE_STATE_UNSUPPORTED {
			return p.GetDetail()
		}
	}
	return ""
}

// checkListCap subscribes to one target over two servers, one with the default cap
// and one with the longest. Both watch the same waits, so what the short list says
// it left out is what the long one has.
func checkListCap(g *grader, _ int) {
	const axis = "listcap"
	dir, err := os.MkdirTemp("", "ptop-selftest-listcap-")
	if err != nil {
		g.broken(axis, "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "listcap", listCapSource, []string{"-O1", "-g", "-fno-omit-frame-pointer", "-pthread",
		fmt.Sprintf("-DLOCKS=%d", listCapLocks), fmt.Sprintf("-DFUNCS=%d", listCapFuncs), fmt.Sprintf("-DBLOCKED=%d", listCapBlocked)})
	if err != nil {
		g.broken(axis, "compile the C target", err)
		return
	}
	target, err := startWaitsTarget(bin)
	if err != nil {
		g.broken(axis, "start the target", err)
		return
	}
	defer target.stop()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type result struct {
		s   *listCapStream
		err error
	}
	results, watching := make(chan result, 2), make(chan struct{}, 2)
	waited := make(chan struct{})
	caps := []int{collector.DefaultListCap, report.CollectorListCap}
	for _, n := range caps {
		go func() {
			s, err := listCapSubscribe(ctx, filepath.Join(dir, fmt.Sprintf("cap%d.sock", n)), target.cmd.Process.Pid, n, watching, waited)
			results <- result{s, err}
		}()
	}
	// Planted once both watch: a wait before an attach would be missing from one.
	for range caps {
		select {
		case <-watching:
		case r := <-results:
			g.broken(axis, "subscribe", r.err)
			return
		}
	}
	if _, err := target.stdin.Write([]byte("\n")); err != nil {
		g.broken(axis, "start the plant", err)
		return
	}
	if err := target.until("waited"); err != nil {
		g.broken(axis, "the plant", err)
		return
	}
	close(waited)
	for range caps {
		r := <-results
		if r.err != nil {
			g.broken(axis, "read the stream", r.err)
			return
		}
		gradeListCap(g, axis, r.s)
	}
}

func gradeListCap(g *grader, axis string, s *listCapStream) {
	at := fmt.Sprintf("cut at %d", s.cap)
	g.check(axis, at+": the handshake says so", s.target.GetListCap() == uint32(s.cap), fmt.Sprint(s.cap), fmt.Sprint(s.target.GetListCap()))

	// The plant is over, so the ranking is by the waits: the words listed are those
	// waited on the most, and the rest are what the snapshot says it left out.
	listed, omitted := min(s.cap, listCapLocks), 0
	for i := range listCapLocks - listed {
		omitted += i + 1
	}
	var sum uint64
	for _, l := range s.locks.GetLocks() {
		sum += l.GetWaiters()
	}
	g.check(axis, at+": the locks listed, of how many, their waits and those of the rest",
		len(s.locks.GetLocks()) == listed && s.locks.TotalLocks != nil && s.locks.GetTotalLocks() == listCapLocks &&
			sum == uint64(listCapWaits-omitted) && s.locks.OmittedWaits != nil && s.locks.GetOmittedWaits() == uint64(omitted) &&
			s.locks.OmittedWaitDelta != nil && s.locks.GetOmittedWaitDelta() == 0,
		fmt.Sprintf("%d of %d, %d and %d, 0 in the last window", listed, listCapLocks, listCapWaits-omitted, omitted),
		fmt.Sprintf("%d of %d, %d and %d, %d in the last window", len(s.locks.GetLocks()), s.locks.GetTotalLocks(), sum,
			s.locks.GetOmittedWaits(), s.locks.GetOmittedWaitDelta()))

	burns, samples := 0, s.profile.GetOmittedSamples()+s.profile.GetUnresolvedSamples()
	for _, f := range s.profile.GetSites() {
		if strings.HasPrefix(f.GetFunc(), "burn_") {
			burns++
		}
		samples += f.GetSamples()
	}
	g.check(axis, at+": the functions named, of those that burned the same", burns == min(s.cap, listCapFuncs),
		fmt.Sprintf("%d of %d", min(s.cap, listCapFuncs), listCapFuncs), fmt.Sprintf("%d of %d", burns, listCapFuncs))
	g.check(axis, at+": the profile's samples, listed and not", samples == s.profile.GetTotalSamples(),
		fmt.Sprint(s.profile.GetTotalSamples()), fmt.Sprint(samples))

	g.note(axis, "%s: the largest profile is %d bytes", at, s.largest)
	if why := s.noWaits(); why != "" {
		g.skip(axis, at+": the blocked threads listed, of how many", why)
		return
	}
	g.check(axis, at+": the blocked threads listed, of how many",
		len(s.waits.GetBlocked()) == min(s.cap, listCapBlocked) && s.waits.GetBlockedTotal() == listCapBlocked,
		fmt.Sprintf("%d of %d", min(s.cap, listCapBlocked), listCapBlocked),
		fmt.Sprintf("%d of %d", len(s.waits.GetBlocked()), s.waits.GetBlockedTotal()))
}

// listCapSubscribe serves pid as `ptop --serve --list-cap` does and reads its stream:
// watching gets a value once every list had a reading, and what it returns was read
// after waited closed, a whole window later.
func listCapSubscribe(ctx context.Context, sock string, pid, listCap int, watching chan<- struct{}, waited <-chan struct{}) (*listCapStream, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{PID: pid, ListCap: listCap, CPUProfHz: 499, WaitsThreshold: 500 * time.Millisecond,
		Disable: onlySubsystems(collector.SubsystemFutex, collector.SubsystemCPUProf, collector.SubsystemThreads, collector.SubsystemWaits)})
	defer feed.Stop()
	ready, served := make(chan struct{}), make(chan error, 1)
	go func() {
		served <- serve.Run(ctx, "unix://"+sock, serve.TargetPID(pid), feed, nil, serve.Options{Ready: ready})
	}()
	select {
	case <-ready:
	case err := <-served:
		return nil, errors.Join(errors.New("serve"), err)
	}
	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stream, err := pb.NewEventStreamServiceClient(conn).Subscribe(ctx, &pb.SubscribeRequest{})
	if err != nil {
		return nil, err
	}

	s := &listCapStream{cap: listCap}
	said := false
	var since time.Time // set once the plant is over
	fresh := map[string]int{}
	for {
		m, err := stream.Recv()
		if err != nil {
			return nil, err
		}
		if t := m.GetMeta().GetTarget(); t != nil {
			s.target = t
		}
		if since.IsZero() {
			select {
			case <-waited:
				since = time.Now()
			default:
			}
		}
		ev := m.GetEvent()
		switch {
		case ev.GetLocks() != nil:
			s.locks = ev.GetLocks()
			fresh["locks"]++
		case ev.GetCpuProfile() != nil:
			s.profile = ev.GetCpuProfile()
			s.largest = max(s.largest, proto.Size(m))
			fresh["profile"]++
		case ev.GetWaits() != nil:
			s.waits = ev.GetWaits()
			fresh["waits"]++
		default:
			continue
		}
		if len(fresh) < 3 && (len(fresh) < 2 || s.waits != nil || s.noWaits() == "") {
			continue
		}
		if !said {
			said = true
			watching <- struct{}{}
			clear(fresh)
			continue
		}
		// Two readings of each begun after the plant: the first one's window has
		// its end in it.
		if !since.IsZero() && time.Since(since) > 3*time.Second && fresh["profile"] > 1 {
			return s, nil
		}
	}
}
