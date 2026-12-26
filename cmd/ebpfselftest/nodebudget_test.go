//go:build linux && ebpf

package main

import "testing"

func TestHardStopDue(t *testing.T) {
	for name, c := range map[string]struct {
		read []float64
		want bool
	}{
		"nothing read":                {nil, false},
		"two readings":                {[]float64{210, 210}, false},
		"held":                        {[]float64{30, 210, 205, 190}, true},
		"the last one under":          {[]float64{210, 210, 210, 119}, false},
		"swinging, as a CI host's":    {[]float64{150.1, 118, 125, 119, 150.1}, false},
		"exactly twice is not beyond": {[]float64{120, 120, 120}, false},
	} {
		if got := hardStopDue(c.read, 60); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
