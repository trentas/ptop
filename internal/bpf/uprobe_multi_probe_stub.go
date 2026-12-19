//go:build linux && !ebpf

package bpf

import "errors"

// probeUprobeMulti has nothing to attach in a build without eBPF.
func probeUprobeMulti() error { return errors.New("this ptop build embeds no eBPF programs") }
