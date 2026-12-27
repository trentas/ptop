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
