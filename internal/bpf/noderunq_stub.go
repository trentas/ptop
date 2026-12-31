//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

var errNodeRunqStub = errors.New("eBPF run-queue tracer not available in this build")

type NodeRunqTracer struct{ NoQuota string }

func OpenNodeRunqTracer() (*NodeRunqTracer, error)           { return nil, errNodeRunqStub }
func (*NodeRunqTracer) Attribute(bool) error                 { return errNodeRunqStub }
func (*NodeRunqTracer) Next() (map[uint64]*NodeRunq, error)  { return nil, errNodeRunqStub }
func (*NodeRunqTracer) Lost() (sum NodeRunqLost, err error)  { return sum, errNodeRunqStub }
func (*NodeRunqTracer) RunTime() (d time.Duration, n uint64) { return 0, 0 }
func (*NodeRunqTracer) MapBytes() uint64                     { return 0 }
func (*NodeRunqTracer) Close() error                         { return nil }
