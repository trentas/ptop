//go:build linux && ebpf

package main

import "testing"

// The frequency grade divides by the observed ratio, so it runs only where
// the clock followed the limits (#277).
func TestClockFollowed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		slow, fast float64 // kHz observed at the minimum and maximum limits
		want       bool
	}{
		{"the Azure runner: the files moved backwards", 3902000, 3544000, false},
		{"a governor that ignores the limits", 2400000, 2400000, false},
		{"within the tolerance", 3000000, 3300000, false},
		{"a clock that followed", 800000, 3600000, true},
		{"just past the tolerance", 3000000, 3301000, true},
		{"nothing read", 0, 3600000, false},
	} {
		if got := clockFollowed(tc.slow, tc.fast); got != tc.want {
			t.Errorf("%s: clockFollowed(%v, %v) = %v, want %v", tc.name, tc.slow, tc.fast, got, tc.want)
		}
	}
}

func TestUnderHypervisor(t *testing.T) {
	for text, want := range map[string]bool{
		"processor\t: 0\nmodel name\t: x\nflags\t\t: fpu aperfmperf hypervisor lahf_lm\n": true,
		"processor\t: 0\nmodel name\t: hypervisor\nflags\t\t: fpu aperfmperf\n":           false,
		"processor\t: 0\nFeatures\t: fp asimd\n":                                          false,
		"":                                                                                false,
	} {
		if got := underHypervisor(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}
