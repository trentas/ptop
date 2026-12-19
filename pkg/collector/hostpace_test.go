package collector

import (
	"reflect"
	"testing"
	"time"
)

func TestPaceOf(t *testing.T) {
	if p := paceOf(nil, 4); p != nil {
		t.Errorf("no CPU measured = %+v, want nil: absent, never zero", p)
	}
	us := time.Microsecond
	p := paceOf([]paceRound{
		{loop: 20 * us, syscall: 32 * 200 * time.Nanosecond},
		{loop: 30 * us, syscall: 32 * 400 * time.Nanosecond},
		{loop: 18 * us, syscall: 32 * 100 * time.Nanosecond},
	}, 4)
	want := &HostPace{LoopNsMedian: 20000, LoopNsMax: 30000, SyscallNsMedian: 200, SyscallNsMax: 400,
		CPUsMeasured: 3, CPUsEligible: 4}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("paceOf = %+v, want %+v", p, want)
	}
	if m, _ := medianMax([]float64{4, 1, 3, 2}); m != 2.5 {
		t.Errorf("median of an even count = %v, want 2.5", m)
	}
}

// Past paceMaxCPUs a sample measures a subset spread across the list, and
// every CPU is measured within one turn of the rotation.
func TestPaceWindow(t *testing.T) {
	few := []int{0, 1, 2, 3}
	if w, next := paceWindow(few, 3); !reflect.DeepEqual(w, few) || next != 0 {
		t.Errorf("4 CPUs = %v (next %d), want all of them", w, next)
	}
	for _, n := range []int{9, 10, 64, 96, 257} {
		cpus := make([]int, n)
		for i := range cpus {
			cpus[i] = 100 + i
		}
		seen := map[int]int{}
		off := 0
		stride := (n + paceMaxCPUs - 1) / paceMaxCPUs
		for s := 0; s < stride; s++ {
			var w []int
			w, off = paceWindow(cpus, off)
			if len(w) > paceMaxCPUs || len(w) == 0 {
				t.Fatalf("%d CPUs: a window of %d", n, len(w))
			}
			if span := w[len(w)-1] - w[0]; n >= 2*paceMaxCPUs && span < n/2 {
				t.Errorf("%d CPUs: window %v spans %d, not the list", n, w, span)
			}
			for _, c := range w {
				seen[c]++
			}
		}
		if len(seen) != n {
			t.Errorf("%d CPUs: %d measured in one turn of %d samples", n, len(seen), stride)
		}
		for c, k := range seen {
			if k != 1 {
				t.Errorf("%d CPUs: CPU %d measured %d times in one turn", n, c, k)
			}
		}
	}
}
