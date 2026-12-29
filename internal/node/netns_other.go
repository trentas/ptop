//go:build !linux

package node

import (
	"errors"
	"net/netip"
	"time"
)

func netnsOf(int) (uint32, time.Duration, error) { return 0, 0, errors.New("node mode runs on Linux") }

func machineAddrs() (uint32, []netip.Addr, error) { return 0, nil, errors.New("not on this system") }
