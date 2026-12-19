//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── ioring: what a full ring drops is counted (#270) ──────────────────────
//
// The io probe names files through a ring: an open's path, a key's first
// call. A reader starved of CPU lets it fill, and a record that does not fit
// was dropped without a trace: the file's writes read "fd=N" and nothing said
// why. Beside six CPU burners the io case lost up to 2,059 names of 20,480.
// An unloaded reader keeps up with the 1MB ring, so this case shrinks both
// rings to one page (bpf.ShrinkIORingsForSelftest) and writes files from
// several threads at once, then grades:
//   - every planted write is counted, under its file's name or "fd=N";
//   - no file is credited a write that is not its own;
//   - the "fd=N" writes are no more than the names the ring lost;
//   - every planted unlink is a record on the fs ring or a counted drop.
//
// The unlinks are graded at the tracer, as mapcalls grades security's: past
// the ring, the collector's queue sheds fs events when its reader falls
// behind, and that hop counts nothing yet (#272). Graded through the collector, 4
// runs of 11 read 1 to 91 unlinks short; in the one run that logged the
// queue's sheds, the 2 missing were the 2 it shed.

const (
	ioRingFiles   = 4000 // written once each, from ioRingThreads at once
	ioRingUnlinks = 500  // after the writes, with the fs ring's reader stopped
)

var fdRow = regexp.MustCompile(`^fd=\d+$`)

func checkIORing(g *grader, pid int) {
	dir, err := os.MkdirTemp("", "ptop-selftest-ioring-")
	if err != nil {
		g.broken("ioring", "a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	path := func(i int) string { return filepath.Join(dir, fmt.Sprintf("f%05d", i)) }

	restore := bpf.ShrinkIORingsForSelftest()
	defer restore()
	threads := 2 * runtime.NumCPU()
	var (
		mu       sync.Mutex
		plantErr error
	)
	fail := func(err error) {
		mu.Lock()
		if plantErr == nil {
			plantErr = err
		}
		mu.Unlock()
	}
	vals, err := collect(collector.NewIOEBPFCollector(), pid, 1500*time.Millisecond, func() {
		var wg sync.WaitGroup
		for t := 0; t < threads; t++ {
			wg.Add(1)
			go func(t int) {
				defer wg.Done()
				quietThread(func() {
					for i := t; i < ioRingFiles; i += threads {
						fd, err := unix.Open(path(i), unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
						if err != nil {
							fail(err)
							return
						}
						_, _ = unix.Write(fd, []byte{1})
						_ = unix.Close(fd)
					}
				})
			}(t)
		}
		wg.Wait()
	})
	if err != nil {
		g.broken("ioring", "attach io with its rings shrunk", err)
		return
	}
	if plantErr != nil {
		g.broken("ioring", "plant the writes and unlinks", plantErr)
		return
	}

	var last collector.IOEBPFSnapshot
	got := false
	for _, v := range vals {
		switch v := v.(type) {
		case collector.IOEBPFSnapshot:
			last, got = v, true
		}
	}
	if !got {
		g.broken("ioring", "an io snapshot", fmt.Errorf("none in %d values", len(vals)))
		return
	}
	rl := last.RingLost
	g.note("ioring", "%d files from %d threads; the rings lost %d opens, %d first calls, %d closes, %d fs events",
		ioRingFiles, threads, rl.Opens, rl.FirstCalls, rl.Closes, rl.FSEvents)
	var named, unnamed, lostRow uint64
	mixed := 0 // a named file with other than its one write
	for _, f := range last.TopFiles {
		switch {
		case strings.HasPrefix(f.Path, dir+"/"):
			named += f.Writes
			if f.Writes != 1 {
				mixed++
			}
		case fdRow.MatchString(f.Path):
			unnamed += f.Writes
		case f.Path == collector.IOLostPath:
			lostRow += f.Writes
		}
	}
	// With no name lost and none counted, the checks below would pass by
	// vacuity. A name lost and not counted is what they exist to fail.
	if rl.Opens+rl.FirstCalls == 0 && unnamed == 0 {
		g.broken("ioring", "fill the shrunk ring", fmt.Errorf("no file lost its name: nothing to grade"))
		return
	}
	g.check("ioring", "every planted write is counted, named or \"fd=N\"", named+unnamed+lostRow == ioRingFiles,
		fmt.Sprint(ioRingFiles), fmt.Sprintf("%d named + %d fd=N + %d unattributed", named, unnamed, lostRow))
	g.check("ioring", "no named file holds a write that is not its own", mixed == 0,
		"0 files", fmt.Sprintf("%d files", mixed))
	g.check("ioring", "the \"fd=N\" writes are no more than the names the ring lost", unnamed <= rl.Opens+rl.FirstCalls,
		fmt.Sprintf("at most %d (%d opens + %d first calls)", rl.Opens+rl.FirstCalls, rl.Opens, rl.FirstCalls), fmt.Sprint(unnamed))

	deleted, dropped, err := plantIORingUnlinks(path)
	if err != nil {
		g.broken("ioring", "unlinks under an io tracer with its rings shrunk", err)
		return
	}
	g.note("ioring", "%d unlinks, the fs ring unread: %d on it, %d dropped", ioRingUnlinks, deleted, dropped)
	if dropped == 0 && deleted == ioRingUnlinks {
		g.broken("ioring", "fill the shrunk fs ring", fmt.Errorf("every unlink fit on the ring: nothing to grade"))
		return
	}
	g.check("ioring", "every planted unlink is a record on the fs ring or a counted drop",
		deleted+dropped == ioRingUnlinks, fmt.Sprint(ioRingUnlinks), fmt.Sprintf("%d records + %d dropped", deleted, dropped))
}

// plantIORingUnlinks unlinks the first ioRingUnlinks files under an io tracer
// with its rings shrunk, and returns the deletes read off its fs ring and the
// fs events it counted as dropped. Nothing reads the ring until the unlinks
// are done: that is the starved reader, by construction. With a reader
// running, CI's runners kept up with one unlinking thread and the page never
// filled.
func plantIORingUnlinks(path func(int) string) (deleted, dropped uint64, err error) {
	t, err := bpf.OpenIOTracer(bpf.TargetPID(os.Getpid()))
	if err != nil {
		return 0, 0, err
	}
	defer t.Close()
	var plantErr error
	quietThread(func() {
		for i := 0; i < ioRingUnlinks; i++ {
			if err := unix.Unlinkat(unix.AT_FDCWD, path(i), 0); err != nil {
				plantErr = err
				return
			}
		}
	})
	var seen atomic.Uint64
	read := make(chan struct{})
	go func() {
		defer close(read)
		for {
			rec, err := t.NextFSEvent()
			if errors.Is(err, io.EOF) {
				return
			}
			if err == nil && rec.Op == bpf.FSOpUnlink && rec.Ret == 0 {
				p := string(rec.Path[:])
				if i := strings.IndexByte(p, 0); i >= 0 {
					p = p[:i]
				}
				if strings.HasPrefix(p, filepath.Dir(path(0))+"/") {
					seen.Add(1)
				}
			}
		}
	}()
	var tot bpf.IOTotals
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if tot, err = t.Totals(); err != nil {
			break
		}
		if seen.Load()+tot.RingLost.FSEvents >= ioRingUnlinks {
			break // the ring drains behind the plant
		}
	}
	t.Interrupt()
	<-read
	if plantErr != nil {
		return 0, 0, plantErr
	}
	if err != nil {
		return 0, 0, err
	}
	return seen.Load(), tot.RingLost.FSEvents, nil
}
