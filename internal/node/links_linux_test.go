package node

import (
	"testing"
	"time"
)

// The kernel's own messages are read: every machine has a loopback.
func TestTheKernelsLinksAreRead(t *testing.T) {
	s, err := openRoute()
	if err != nil {
		t.Skipf("no routing socket: %v", err)
	}
	l := newLinkLane(func() (linkSocket, error) { return s, nil })
	if why := l.start(); why != "" {
		t.Fatal(why)
	}
	defer l.stop()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if l.read(); l.was[1].name == "lo" {
			return
		}
	}
	t.Errorf("no loopback in %v", l.was)
}

// The machine's own routing socket is waited for, and closes under a wait.
func TestTheRoutingSocketIsWaitedFor(t *testing.T) {
	s, err := openRoute()
	if err != nil {
		t.Fatal(err)
	}
	l := newLinkLane(func() (linkSocket, error) { return s, nil })
	if why := l.start(); why != "" {
		t.Fatal(why)
	}
	r := &Recorder{stop: make(chan struct{}), links: l}
	told := func() bool { _, told := l.read(); return told }
	if !r.waitFor(l.opened(), 5*time.Second, told) || len(l.was) == 0 {
		t.Errorf("no link was listed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for l.opened() != nil {
			r.waitFor(l.opened(), time.Minute, told)
		}
	}()
	time.Sleep(20 * time.Millisecond)
	l.stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the wait outlived the socket")
	}
}
