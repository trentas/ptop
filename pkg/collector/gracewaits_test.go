package collector

import (
	"reflect"
	"testing"
	"time"

	"github.com/trentas/ptop/internal/bpf"
)

// The grace window is the reading at the exit less the reading at the SIGTERM
// (#241). Each rule below is one that, broken, gives a confident wrong number.
func TestGraceWindow(t *testing.T) {
	table := syscallTable("amd64")
	futex := class(nrOf(t, table, "futex"), 0, 0)
	sockRead := class(nrOf(t, table, "read"), bpf.FdClassSocket, 0)
	sleep := class(nrOf(t, table, "nanosleep"), 0, 0)

	// At the SIGTERM: 4 futex waits had ended (40ms), a socket read has been
	// open 7ms, a sleep had ended (5ms) and none since, and the pipe read is
	// a thread the kernel never saw go to sleep.
	mark := bpf.OffCPUReading{
		Classes: map[bpf.OffCPUClass]bpf.OffCPUClassStat{
			futex: {Count: 4, SumNs: 40e6},
			sleep: {Count: 1, SumNs: 5e6},
		},
		Open: []bpf.OffCPUOpen{{TID: 11, Class: sockRead, Ns: 7e6}},
		At:   1_000_000_000,
	}
	m := &graceMark{termNs: 998_000_000, at: mark.At, threads: 3, base: graceTotals(mark, table, true)}
	m.unseen[OffCPUOther] = 1

	// At the exit: 2 more futex waits (30ms), the socket read ended at 307ms
	// whole, and a thread's last switch-out closes no wait of its own. The
	// sleep reads 1ms lower than at the mark: a reading taken while a wait
	// ends can miss it.
	exit := bpf.OffCPUReading{
		Classes: map[bpf.OffCPUClass]bpf.OffCPUClassStat{
			futex:    {Count: 6, SumNs: 70e6},
			sockRead: {Count: 1, SumNs: 307e6},
			sleep:    {Count: 1, SumNs: 4e6},
		},
		Open: []bpf.OffCPUOpen{{TID: 12, Class: futex, Ns: 1e9}},
		At:   1_400_000_000,
	}
	got := graceDiff(m, graceTotals(exit, table, false))
	want := &GraceWaits{
		MarkLag: 2 * time.Millisecond,
		Threads: 3,
		Reasons: []GraceReason{
			// The socket read from the mark, not from its start.
			{Reason: OffCPUNet, Count: 1, SumNs: 300e6},
			{Reason: OffCPULock, Count: 2, SumNs: 30e6},
		},
		Unseen: []GraceUnseen{{Reason: OffCPUOther, Threads: 1}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("graceDiff:\n got %+v\nwant %+v", got, want)
	}
}

// A mark taken before the kernel stamped the SIGTERM (clocks read on two CPUs)
// has no lag, never a wrapped one.
func TestGraceMarkLagNeverWraps(t *testing.T) {
	m := &graceMark{termNs: 10, at: 9}
	if g := graceDiff(m, [offCPUReasons]graceAcc{}); g.MarkLag != 0 || len(g.Reasons) != 0 {
		t.Errorf("graceDiff = %+v, want no lag and no reasons", g)
	}
}
