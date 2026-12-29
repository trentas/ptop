//go:build !linux

package node

import (
	"errors"
	"time"

	pb "github.com/trentas/ptop/pkg/streampb"
)

func hostPIDs() error { return errNotHostPIDs }

func processNow(pid int) *pb.NodeProcess { return &pb.NodeProcess{Pid: uint32(pid)} }

func sameProcess(uint32, time.Duration) error { return errors.New("node mode runs on Linux") }

func processCost(int) (cpu time.Duration, rss uint64, ok bool) { return 0, 0, false }
