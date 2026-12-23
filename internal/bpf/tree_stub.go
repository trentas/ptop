//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"time"
)

// TreeMembers mirrors the real type (#226): a command's tree followed in the
// kernel needs eBPF.
type TreeMembers struct{}

const (
	TreeMembersMax = 16384
	TreeLaunchWait = time.Second
)

var errTreeStub = errors.New("a command's tree followed in the kernel needs eBPF, not available in this build")

func NewTreeMembers() (*TreeMembers, error)               { return nil, errTreeStub }
func (*TreeMembers) Arm(int) error                        { return errTreeStub }
func (*TreeMembers) Disarm(time.Duration) (uint32, error) { return 0, errTreeStub }
func (*TreeMembers) Len() (int, error)                    { return 0, errTreeStub }
func (*TreeMembers) Close()                               {}
