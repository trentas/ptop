//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

type DBClientTracer struct{}

func OpenDBClientTracer(Target, []DBPeerConfig) (*DBClientTracer, error) {
	return nil, errors.New("eBPF not available in this build")
}
func (*DBClientTracer) Peers() ([]DBPeer, DBLost, error)     { return nil, DBLost{}, nil }
func (*DBClientTracer) Connections() ([]DBConnection, error) { return nil, nil }
func (*DBClientTracer) Now() (uint64, error)                 { return 0, nil }
func (*DBClientTracer) RunTime() (time.Duration, uint64)     { return 0, 0 }
func (*DBClientTracer) MapBytes() uint64                     { return 0 }
func (*DBClientTracer) Close() error                         { return nil }
