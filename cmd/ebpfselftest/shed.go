//go:build linux && ebpf

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/report"
	"github.com/trentas/ptop/internal/serve"
	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// ─── shed: what a collector's queue sheds is counted (#272) ────────────────
//
// A collector's 64-slot queue is read by the bus, whose handlers run inline.
// When one is slow the queue fills, and publish sheds per-occurrence values
// first (#121). That used to go uncounted: graded through the collector,
// mapcalls read security 251 exec mappings short and ioring 1 to 91 unlinks
// short, with nothing anywhere saying so.
//
// The case plants that slow consumer. In a capture of the io probe, a bus
// handler holds the drain while 500 files are unlinked, and lets go once the
// shed has settled. Every planted unlink must then be in the report's fs
// section, in its shed, or a counted drop off the ring. The JSONL export, the
// stream's other surface, must record the same shed in band.

const (
	shedUnlinks = 500
	shedWindow  = 6 * time.Second
)

func checkShed(g *grader, pid int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-shed-")
	if err != nil {
		g.broken("shed", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	path := func(i int) string { return filepath.Join(dir, fmt.Sprintf("f%04d", i)) }
	for i := 0; i < shedUnlinks; i++ {
		if err := os.WriteFile(path(i), nil, 0o600); err != nil {
			g.broken("shed", "create the files to unlink", err)
			return
		}
	}
	export := filepath.Join(dir, "export.jsonl")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := collector.StartFeed(ctx, collector.SetConfig{
		PID:     pid,
		Disable: onlySubsystems(collector.SubsystemIO),
		ListCap: report.CollectorListCap,
	})
	defer feed.Stop()

	started := make(chan struct{})
	res := make(chan captureResult, 1)
	go func() {
		r, err := serve.Capture(ctx, serve.TargetPID(pid), feed, nil, serve.CaptureOptions{
			For: shedWindow, ListCap: report.CollectorListCap, Started: started, JSONLPath: export,
		})
		res <- captureResult{r, err}
	}()
	select {
	case <-started:
	case x := <-res:
		g.broken("shed", "start the capture", x.err)
		return
	}
	// Past io's first reading in the window, its baseline.
	time.Sleep(1200 * time.Millisecond)

	// The slow consumer: every drain of the bus waits here until release.
	release := make(chan struct{})
	var once sync.Once
	letGo := func() { once.Do(func() { close(release) }) }
	defer letGo()
	h := feed.Bus.AddHandler(func(any) { <-release })

	var plantErr error
	quietThread(func() {
		for i := 0; i < shedUnlinks; i++ {
			if err := unix.Unlinkat(unix.AT_FDCWD, path(i), 0); err != nil {
				plantErr = err
				return
			}
		}
	})
	// The fs ring drains into the full queue behind the plant: wait until
	// io's shed count has held still for 300ms.
	ioShed := func() uint64 {
		var n uint64
		for _, c := range feed.Set.Shed() {
			if c.Probe == collector.SubsystemIO {
				n += c.Count
			}
		}
		return n
	}
	last, still := ioShed(), time.Now()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if n := ioShed(); n != last {
			last, still = n, time.Now()
		} else if time.Since(still) >= 300*time.Millisecond {
			break
		}
	}
	letGo()
	feed.Bus.RemoveHandler(h)
	if plantErr != nil {
		g.broken("shed", "unlink the planted files", plantErr)
		return
	}

	x := <-res
	if x.err != nil {
		g.broken("shed", "the capture", x.err)
		return
	}
	io := x.r.GetIo()
	deleted := io.GetFs().GetDeleted()
	ringLost := io.GetRingLost().GetFsEvents()
	var shed uint64
	for _, s := range x.r.GetShed() {
		if s.GetProbe() == collector.SubsystemIO && s.GetPayload() == "fs_event" {
			shed = s.GetCount()
		}
	}
	g.note("shed", "%d unlinks behind a stalled bus: %d in the report, %d shed, %d dropped off the ring", shedUnlinks, deleted, shed, ringLost)
	if shed == 0 && deleted == shedUnlinks {
		g.broken("shed", "fill io's queue", fmt.Errorf("every unlink reached the report: nothing to grade"))
		return
	}
	g.check("shed", "every planted unlink is in the report, in its shed, or dropped off the ring",
		deleted+shed+ringLost == shedUnlinks, fmt.Sprint(shedUnlinks),
		fmt.Sprintf("%d reported + %d shed + %d off the ring", deleted, shed, ringLost))

	inBand, err := exportedShed(export)
	if err != nil {
		g.broken("shed", "read the JSONL export", err)
		return
	}
	g.check("shed", "the JSONL export records the shed in band", inBand == shed,
		fmt.Sprint(shed), fmt.Sprint(inBand))
}

// exportedShed is io's fs_event shed in the last meta of a JSONL export that
// carried one. The counts are cumulative since the probes started, and the
// window opened after they did.
func exportedShed(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var n uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var r pb.SubscribeResponse
		if err := protojson.Unmarshal(sc.Bytes(), &r); err != nil {
			return 0, err
		}
		for _, s := range r.GetMeta().GetShed() {
			if s.GetProbe() == collector.SubsystemIO && s.GetPayload() == "fs_event" {
				n = s.GetCount()
			}
		}
	}
	return n, sc.Err()
}
