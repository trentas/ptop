package main

import (
	"os"
	"strings"
	"testing"
)

// A container's first process is pid 1 too, and must not mount or power off.
func TestOnlyTheVMsInitIsInit(t *testing.T) {
	for _, c := range []struct {
		pid  int
		mark string
		want bool
	}{{1, "1", true}, {1, "", false}, {2, "1", false}} {
		if got := isVMInit(c.pid, c.mark); got != c.want {
			t.Errorf("isVMInit(%d, %q) = %v, want %v", c.pid, c.mark, got, c.want)
		}
	}
	b, err := os.ReadFile("run.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), " "+initMark+"=1 ") {
		t.Errorf("run.sh does not set %s=1 on the kernel's command line", initMark)
	}
}
