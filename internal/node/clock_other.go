//go:build !linux

package node

import "time"

// bootWall has no reader: node mode needs eBPF.
func bootWall() time.Time { return time.Time{} }
