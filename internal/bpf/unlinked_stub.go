//go:build !linux || !ebpf

package bpf

import "errors"

// UnlinkedReader needs eBPF.
type UnlinkedReader struct{}

func OpenUnlinkedReader() (*UnlinkedReader, error) {
	return nil, errors.New("unlinked: built without eBPF")
}

func (*UnlinkedReader) Read() ([]UnlinkedFile, error) {
	return nil, errors.New("unlinked: built without eBPF")
}

func (*UnlinkedReader) Close() error { return nil }
