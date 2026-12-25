package serve

import (
	"strings"
	"testing"
	"time"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestStartupEnumsMatchTheWire(t *testing.T) {
	for _, c := range []struct {
		what   string
		wire   map[int32]string
		values []uint8
		names  string
	}{
		{"end", pb.StartupEnd_name, []uint8{uint8(collector.StartupAccepted), uint8(collector.StartupDeadline), uint8(collector.StartupExited)},
			"STARTUP_END_ACCEPTED STARTUP_END_DEADLINE STARTUP_END_EXITED"},
		{"no accept", pb.StartupNoAccept_name, []uint8{uint8(collector.StartupNoListener), uint8(collector.StartupNoConnection)},
			"STARTUP_NO_ACCEPT_NO_LISTENER STARTUP_NO_ACCEPT_NO_CONNECTION"},
		{"milestone", pb.StartupMilestoneKind_name, []uint8{uint8(collector.StartupMilestoneExec), uint8(collector.StartupMilestoneFirstDNS),
			uint8(collector.StartupMilestoneFirstConnect), uint8(collector.StartupMilestoneListen),
			uint8(collector.StartupMilestoneFirstAccept), uint8(collector.StartupMilestoneExit)},
			"STARTUP_MILESTONE_KIND_EXEC STARTUP_MILESTONE_KIND_FIRST_DNS STARTUP_MILESTONE_KIND_FIRST_CONNECT STARTUP_MILESTONE_KIND_LISTEN STARTUP_MILESTONE_KIND_FIRST_ACCEPT STARTUP_MILESTONE_KIND_EXIT"},
	} {
		var got []string
		for _, v := range c.values {
			got = append(got, c.wire[int32(v)])
		}
		if s := strings.Join(got, " "); s != c.names || len(c.wire) != len(c.values)+1 {
			t.Errorf("%s: %s (%d on the wire)", c.what, s, len(c.wire))
		}
	}
}

func TestToEventStartup(t *testing.T) {
	ev := toEvent(1, "", collector.Startup{
		End: collector.StartupExited, Duration: 9 * time.Second, Exit: &collector.ExitStatus{Exited: true, Status: 3},
		NoAccept: collector.StartupNoListener,
		Milestones: []collector.StartupMilestone{{Kind: collector.StartupMilestoneExec, PID: 7, Comm: "sh"},
			{Kind: collector.StartupMilestoneFirstAccept, Offset: 5, Port: 80}},
		Phases: []collector.StartupPhase{{Wall: 9, Time: collector.StartupTime{OnCPU: 1, Other: collector.StartupOther{Lock: 2, Child: 3}},
			Peers: []collector.StartupPeerWait{{Address: "10.0.0.1:5432", Wait: 4}}}},
		Dependencies: []collector.StartupDependency{{Address: "10.0.0.1:5432", Attempts: 3, Reset: 1, Waited: 4}},
	})
	d := ev.GetStartup()
	if d == nil || ev.GetCategory() != pb.Category_CATEGORY_PROCESS || d.GetExit().GetStatus() != 3 || d.GetDurationNs() != 9e9 || d.GetLost() == nil {
		t.Fatalf("event: %v", ev)
	}
	// The first accept has no process, and a pid of 0 would name one.
	if m := d.GetMilestones(); m[0].GetPid() != 7 || m[1].Pid != nil || m[1].GetPort() != 80 {
		t.Errorf("milestones: %v", m)
	}
	if p := d.GetPhases()[0]; p.GetTime().GetOtherNs() != 5 || p.GetTime().GetOther().GetChildNs() != 3 || p.GetPeers()[0].GetNs() != 4 {
		t.Errorf("phase: %v", p)
	}
	if x := d.GetDependencies()[0]; x.GetAttempts() != 3 || x.GetReset_() != 1 || x.GetWaitedNs() != 4 {
		t.Errorf("dependency: %v", x)
	}
}

// Sent once, it is not a kind of reading a report waits to see again: the
// window of a command would stay open for treeSettleMax.
func TestStartupIsNoReading(t *testing.T) {
	r := &readingWatch{floor: time.Nanosecond}
	r.Emit(&pb.Event{Payload: &pb.Event_Startup{Startup: &pb.Startup{}}})
	r.mark()
	time.Sleep(time.Millisecond)
	if !r.settled() {
		t.Error("the watch waits for a second startup document")
	}
}
