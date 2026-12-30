package bpf

import (
	"strings"
	"syscall"
	"testing"
)

func TestCalibrationProcessTimesItsCalls(t *testing.T) {
	p, err := startCalibProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	for _, body := range []bool{false, true, false} {
		ns, err := p.perCall(body)
		if err != nil {
			t.Fatal(err)
		}
		if ns <= 0 || ns > 1000 {
			t.Errorf("a bare call, body %v: %gns", body, ns)
		}
	}
}

// What kills the process is an error with its reason, and nothing of ptop's (#379).
func TestCalibrationProcessThatDies(t *testing.T) {
	p, err := startCalibProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if _, err := p.perCall(false); err != nil {
		t.Fatal(err)
	}
	if err := p.cmd.Process.Signal(syscall.SIGSEGV); err != nil {
		t.Fatal(err)
	}
	if _, err := p.perCall(false); err == nil || !strings.Contains(err.Error(), "segmentation fault") {
		t.Errorf("after a SIGSEGV: %v", err)
	}
}
