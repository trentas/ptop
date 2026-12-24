//go:build !linux

package node

import "time"

func self() (time.Duration, uint64, bool) { return 0, 0, false }
