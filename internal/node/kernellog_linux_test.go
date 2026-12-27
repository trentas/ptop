package node

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/trentas/ptop/pkg/streampb"
)

// polledLog can be waited for, as /dev/kmsg can.
type polledLog struct {
	fakeLog
	polled
	event int
}

func (l *polledLog) open() (logFile, error) { return l, nil }
func (l *polledLog) Close() error           { return nil }

func (l *polledLog) Read(b []byte) (int, error) {
	n, err := l.fakeLog.Read(b)
	if err != nil { // all was read
		_, _ = unix.Read(l.event, make([]byte, 8))
	}
	return n, err
}

// Who asks for a window that ends now is told of a line written just before.
func TestALogLineIsReadAsItIsWritten(t *testing.T) {
	missed := 0
	const asks = 10
	for range asks {
		event, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		p, err := newPolled(event, "eventfd")
		if err != nil {
			t.Fatal(err)
		}
		defer p.f.Close()
		log := &polledLog{event: event, polled: p}
		r, _ := testRecorder(t, Options{setting: hungOn, openLog: log.open})
		from := time.Now()
		time.Sleep(13 * time.Millisecond)
		log.say(3, "an error nobody knows")
		_, _ = unix.Write(event, []byte{1, 0, 0, 0, 0, 0, 0, 0})
		time.Sleep(20 * time.Millisecond) // it wakes
		s, err := r.Summarize(context.Background(), &pb.SummarizeRequest{From: timestamppb.New(from), To: timestamppb.New(time.Now())})
		if err != nil {
			t.Fatal(err)
		}
		if n := hostEvents(t, s, unclassified); n.Count == nil || *n.Count != 1 {
			missed++
		}
	}
	if missed > 2 { // a busy machine wakes it late
		t.Errorf("%d of %d answers missed the line", missed, asks)
	}
}
