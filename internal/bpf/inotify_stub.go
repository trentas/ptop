//go:build !linux || !ebpf

package bpf

import "errors"

// InotifyReader needs eBPF.
type InotifyReader struct{}

func OpenInotifyReader() (*InotifyReader, error) {
	return nil, errors.New("inotify: built without eBPF")
}

func (*InotifyReader) Read() ([]InotifyHeld, error) {
	return nil, errors.New("inotify: built without eBPF")
}

func (*InotifyReader) Close() error { return nil }
