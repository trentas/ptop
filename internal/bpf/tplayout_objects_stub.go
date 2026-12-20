//go:build !linux || !ebpf

package bpf

// tracepointObjects: a build without eBPF embeds no object to check.
func tracepointObjects() []tpObject { return nil }
