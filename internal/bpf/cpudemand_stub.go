//go:build !linux || !ebpf

package bpf

import "errors"

var errNoRunnable = errors.New("this build has no eBPF")

// RunnableReader needs eBPF.
type RunnableReader struct{}

func OpenRunnableReader() (*RunnableReader, error)     { return nil, errNoRunnable }
func (*RunnableReader) Watch(string) error             { return errNoRunnable }
func (*RunnableReader) Read() (RunnableReading, error) { return RunnableReading{}, errNoRunnable }
func (*RunnableReader) Close() error                   { return nil }
