package node

import (
	"fmt"
	"os"
	"testing"
)

// Node mode places every event by the machine's boot, which only Linux is read
// for (bootWall). Elsewhere it does not start, and there is nothing to test.
func TestMain(m *testing.M) {
	if bootWall().IsZero() {
		fmt.Println("skipped: node mode needs Linux")
		return
	}
	os.Exit(m.Run())
}
