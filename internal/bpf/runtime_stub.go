//go:build !linux || !ebpf

package bpf

import (
	"errors"
	"io"
	"time"
)

func CountRunTime() (io.Closer, error) { return nil, errors.New("this build has no eBPF") }
func ProgramTime(int) time.Duration    { return 0 }
