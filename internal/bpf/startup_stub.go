//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

var errStartupStub = errors.New("eBPF startup tracer not available in this build")

type StartupTracer struct{}

func OpenStartupTracer(Target, time.Duration) (*StartupTracer, error) { return nil, errStartupStub }
func (*StartupTracer) Ended() (bool, error)                           { return false, errStartupStub }
func (*StartupTracer) Read() (StartupReading, error)                  { return StartupReading{}, errStartupStub }
func (*StartupTracer) SetPathClasses(map[string]uint8) error          { return errStartupStub }
func (*StartupTracer) Close() error                                   { return nil }
