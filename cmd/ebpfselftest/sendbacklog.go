//go:build linux && ebpf

package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/pkg/collector"
)

// ─── sendbacklog: what a send waited behind (#249) ─────────────────────────
//
// Four connections of the target's, to peers in another process:
//
//   - 127.0.0.21 reads nothing, and talks every 100ms. The target writes until
//     its peer's window is full and, once nothing more goes, blSmall more. What
//     its own socket says before that write and after it (TCP_INFO's
//     notsent_bytes, SO_MEMINFO's wmem_queued) are the two answers: what the
//     send found, and what it left. Then it writes no more, and the value ages:
//     what it receives meanwhile is no send.
//   - 127.0.0.22 reads nothing either, and the target's socket drops every
//     acknowledgement, so its data is repeated: read again at each repeat.
//   - 127.0.0.23 answers each byte: 0, measured.
//   - 127.0.0.24 talks and is never written to: no value.
//
// Two probes watch at once, one on each byte lane: the kprobes' is the
// tracepoints' with one of them mislaid (tplayout.go). Before 6.4 both are
// kprobes, and grade the same side.
const (
	blBig   = 1 << 20
	blSmall = 1000
)

// blSocket is what the target's own socket says is queued to send.
type blSocket struct{ notsent, wmem uint64 }

func (b blSocket) String() string { return fmt.Sprintf("%d not sent, %d queued", b.notsent, b.wmem) }

// withFD runs fn on c's descriptor.
func withFD(c net.Conn, fn func(fd int) error) error {
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := raw.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

func readBacklog(c net.Conn) (blSocket, error) {
	info, err := tcpInfo(c)
	if err != nil {
		return blSocket{}, err
	}
	var mem [16]uint32 // SK_MEMINFO_*, by index
	err = withFD(c, func(fd int) error {
		n := uint32(unsafe.Sizeof(mem))
		if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
			uintptr(unsafe.Pointer(&mem[0])), uintptr(unsafe.Pointer(&n)), 0); e != 0 {
			return e
		}
		return nil
	})
	return blSocket{notsent: uint64(info.Notsent_bytes), wmem: uint64(mem[5])}, err // SK_MEMINFO_WMEM_QUEUED
}

// settledBacklog is the socket's backlog once nothing more of it goes.
func settledBacklog(c net.Conn) (blSocket, error) {
	var last blSocket
	for range 50 {
		b, err := readBacklog(c)
		if err != nil {
			return b, err
		}
		if b.notsent > 0 && b == last {
			return b, nil
		}
		last = b
		time.Sleep(100 * time.Millisecond)
	}
	return last, fmt.Errorf("the backlog never settled: %v", last)
}

// blReading is a row as it arrived.
type blReading struct {
	collector.NetConn
	at time.Time
}

func checkSendBacklog(g *grader, pid int) {
	broken := func(what string, err error) bool {
		if err != nil {
			g.broken("sendbacklog", what, err)
		}
		return err != nil
	}
	var addrs [4]string
	for i, spec := range []string{
		zwSinkSpec + "127.0.0.21,20000,talk", zwSinkSpec + "127.0.0.22,20000",
		peerServeSpec + "127.0.0.23", zwSinkSpec + "127.0.0.24,20000,talk"} {
		port, stop, err := startServingPeer(spec)
		if broken("a peer", err) {
			return
		}
		defer stop()
		addrs[i] = fmt.Sprintf("127.0.0.%d:%d", 21+i, port)
	}

	// A probe on each lane, on this process.
	type watcher struct {
		name, lane string
		caveat     string
		rows       map[string]blReading
	}
	var mu sync.Mutex
	done := make(chan struct{})
	defer close(done)
	watch := func(name, lane string) *watcher {
		c := collector.NewNetworkEBPFCollector()
		if err := c.Start(pid); err != nil {
			g.broken("sendbacklog", "the probe on "+name, err)
			return nil
		}
		w := &watcher{name: name, lane: lane, caveat: c.Caveat(), rows: map[string]blReading{}}
		go func() {
			defer c.Stop()
			for {
				select {
				case <-done:
					return
				case v := <-c.Subscribe():
					if conns, ok := v.([]collector.NetConn); ok {
						mu.Lock()
						for _, nc := range conns {
							w.rows[nc.Remote] = blReading{nc, time.Now()}
						}
						mu.Unlock()
					}
				}
			}
		}()
		return w
	}
	restore := bpf.MislayTracepointForSelftest("sock", "sock_send_length", "ret", 24)
	onKprobe := watch("the kprobes", bpf.NetByteLaneKprobe)
	restore()
	lane := bpf.NetByteLaneTracepoint
	if bpf.MeasureAttachPoints().NetKprobeLane {
		lane = bpf.NetByteLaneKprobe // before 6.4, or a build that skips the tracepoints
	}
	onDefault := watch("this kernel's own lane, the "+lane, lane)
	if onKprobe == nil || onDefault == nil {
		return
	}

	var conns [4]net.Conn
	for i, a := range addrs {
		c, err := net.Dial("tcp4", a)
		if broken("connect", err) {
			return
		}
		defer c.Close()
		conns[i] = c
	}
	for _, c := range []net.Conn{conns[0], conns[3]} {
		go func() { _, _ = io.Copy(io.Discard, c) }() // the talk
	}
	for _, c := range conns[:2] {
		_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if broken("room to write", withFD(c, func(fd int) error {
			return errors.Join(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4*blBig),
				// A host may keep it at 128 KiB (tcp_notsent_lowat), and the write waits.
				unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, math.MaxInt32))
		})) {
			return
		}
	}

	buf := make([]byte, blBig)
	if _, err := conns[2].Write(buf[:peerReq]); broken("write to 127.0.0.23", err) {
		return
	}
	// Until the peer's window is full, whatever this host's buffers are.
	for range 64 {
		if _, err := conns[0].Write(buf); broken("write to 127.0.0.21", err) {
			return
		}
		time.Sleep(20 * time.Millisecond)
		if b, err := readBacklog(conns[0]); err != nil || b.notsent > 0 {
			break
		}
	}
	found, err := settledBacklog(conns[0])
	if broken("127.0.0.21's backlog", err) || broken("drop the acknowledgements of 127.0.0.22", dropAll(conns[1])) {
		return
	}
	wrote := time.Now()
	if _, err := conns[0].Write(buf[:blSmall]); broken("write to 127.0.0.21", err) {
		return
	}
	left, err := readBacklog(conns[0])
	if err == nil && left.notsent != found.notsent+blSmall {
		err = fmt.Errorf("the socket held %v before a write of %d, and %v after it", found, blSmall, left)
	}
	if broken("the planted backlog", err) {
		return
	}
	if _, err := conns[1].Write(buf); broken("write to 127.0.0.22", err) {
		return
	}
	// Its data is repeated 0.2, 0.6 and 1.4s on, or so, and next at 3.
	time.Sleep(time.Until(wrote.Add(2600 * time.Millisecond)))
	repeated, err := readBacklog(conns[1])
	if err == nil && repeated.notsent == 0 {
		err = errors.New("nothing of 127.0.0.22's is unsent")
	}
	if broken("the repeated connection", err) {
		return
	}

	mu.Lock()
	defer mu.Unlock()
	show := func(r blReading) string {
		if r.at.IsZero() {
			return "no row"
		}
		if !r.BacklogRead {
			return "absent"
		}
		return fmt.Sprintf("%v, %.0fms old", blSocket{r.NotSentBytes, r.WmemQueuedBytes}, r.BacklogAgeMs)
	}
	for _, w := range []*watcher{onKprobe, onDefault} {
		want, side, say := left, "what the write left", "left behind it"
		if w.lane == bpf.NetByteLaneKprobe {
			want, side, say = found, "what the write found", "found before it"
		}
		r := w.rows[addrs[0]]
		g.check("sendbacklog", w.name+": "+side+", as the target's own socket has it",
			r.BacklogRead && r.NotSentBytes == want.notsent && r.WmemQueuedBytes == want.wmem, want.String(), show(r))
		g.check("sendbacklog", w.name+": the probe says which side of a send it is", strings.Contains(w.caveat, say), say, w.caveat)
		// The reading arrives after it is taken, and the write ends after wrote.
		since := float64(r.at.Sub(wrote).Microseconds()) / 1e3
		g.check("sendbacklog", w.name+": as old as the last write, though data has come since",
			r.BacklogRead && since > 1500 && r.BacklogAgeMs <= since && r.BacklogAgeMs > since-300,
			fmt.Sprintf("%.0fms, less up to 300ms", since), show(r))
		r = w.rows[addrs[1]]
		since = float64(r.at.Sub(wrote).Microseconds()) / 1e3
		g.check("sendbacklog", w.name+": a connection that only repeats its data, read at a repeat",
			r.BacklogRead && r.NotSentBytes == repeated.notsent && r.BacklogAgeMs < since-1000,
			fmt.Sprintf("%d not sent, under %.0fms old", repeated.notsent, since-1000), show(r))
		r = w.rows[addrs[2]]
		g.check("sendbacklog", w.name+": nothing held back is 0", r.BacklogRead && r.NotSentBytes == 0, "0 not sent", show(r))
		r = w.rows[addrs[3]]
		g.check("sendbacklog", w.name+": no write, no value", !r.at.IsZero() && r.RxBytes > 0 && !r.BacklogRead, "absent", show(r))
	}
}
