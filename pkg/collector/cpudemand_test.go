package collector

import (
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

func TestCPUDemandCgroup(t *testing.T) {
	for _, tc := range []struct {
		text, want string
		never      bool
	}{
		{"0::/a/b\n", "/a/b", false},
		{"0::/\n", "", true},
		{"5:cpu,cpuacct:/a\n1:name=systemd:/a\n0::/a\n", "", true}, // v1, and hybrid
		{"5:memory:/a\n0::/a\n", "/a", false},
		{"5:cpuset:/a\n0::/a\n", "/a", false},
		{"", "", false},
	} {
		got, err := cpuDemandCgroup(tc.text)
		var never errCPUDemandUnsupported
		if got != tc.want || errors.As(err, &never) != tc.never || (err == nil) != (tc.want != "") {
			t.Errorf("%q = %q, %v; want %q, unsupported %v", tc.text, got, err, tc.want, tc.never)
		}
	}
}

func TestCPUDemandLevels(t *testing.T) {
	files := map[string]string{
		"/pod/cpu.max": "50000 100000", "/pod/c/cpu.max": "12000 20000", "/pod/c/x/cpu.max": "max 100000",
		"/pod/cpu.max.burst": "10000",
	}
	read := func(cg, file string) string { return files[cg+"/"+file] }
	l := cpuDemandLevels("/pod/c/x", read)
	if len(l) != 3 || l[0].quota != 0 || l[1].cores() != 0.6 || l[2].cores() != 0.5 || l[2].up != 2 || l[2].burst != 10*time.Millisecond {
		t.Fatalf("levels = %+v", l)
	}
	if i := tightest(l); i != 2 {
		t.Errorf("tightest = %d, want the pod's", i)
	}
	files["/pod/cpu.max"] = "60000 100000"
	if i := tightest(cpuDemandLevels("/pod/c/x", read)); i != 1 {
		t.Errorf("of two alike = %d, want the nearest", i)
	}
	if i := tightest(cpuDemandLevels("/a/b", read)); i != 0 {
		t.Errorf("with none = %d, want its own", i)
	}
	for _, bad := range []string{"", "max", "x 100000", "5 0", "-1 100000"} {
		if _, ok := parseCPUMax(bad); ok {
			t.Errorf("%q was read as a quota", bad)
		}
	}
}

// Each value is in the bucket whose bound is the first at or over it.
func TestCPUDemandBuckets(t *testing.T) {
	for _, v := range []float64{0, 0.001, 1.0 / 64, 0.0157, 0.5, 0.6, 1, 1.0001, 7.99, 8, 383.2} {
		i := cpuDemandBucketOf(v, cpuDemandFirst)
		if hi := cpuDemandBound(i, cpuDemandFirst); v > hi*(1+1e-9) || i > 0 && v <= cpuDemandBound(i-1, cpuDemandFirst)*(1-1e-9) {
			t.Errorf("%v is in the bucket up to %v", v, hi)
		}
	}
	for n, want := range map[uint32]uint32{0: 0, 1: 1, 64: 64, 65: 66, 66: 66, 128: 128} {
		if got := runnableBucketOf(n); got != want {
			t.Errorf("%d threads in the bucket up to %d, want %d", n, got, want)
		}
	}
	for n := uint32(65); n < 5000; n++ {
		if b := runnableBucketOf(n); b < n {
			t.Fatalf("%d threads in the bucket up to %d", n, b)
		}
	}
}

func TestCPUDemandAgg(t *testing.T) {
	const ms = time.Millisecond
	var a cpuDemandAgg
	a.restart(cpuDemandLevel{cgroup: "/a", cpuQuota: cpuQuota{period: 100 * ms, quota: 50 * ms}}, 1)
	at := func(when time.Duration, usageMs, throttled, elsewhere uint64) {
		a.add(cpuDemandReading{at: when, stat: cpuStat{usageUsec: usageMs * 1000, throttled: throttled}, elsewhere: elsewhere})
	}
	at(0, 0, 0, 0)
	at(100*ms, 25, 0, 0)  // 0.25 of a core
	at(203*ms, 50, 0, 0)  // 3ms late, and over what it took
	at(300*ms, 100, 1, 0) // held back
	at(400*ms, 110, 1, 1) // by another level
	at(500*ms, 160, 2, 2) // by both: this one's
	at(720*ms, 200, 2, 2) // two periods in one: no measurement
	at(820*ms, 200, 2, 2) // idle
	a.gap(3)
	at(1200*ms, 900, 2, 2) // the first after a gap ends no period
	d := a.snapshot(time.Unix(1, 0))
	want := []CPUDemandBucket{{cpuDemandFirst, 1}, {0.25, 2}}
	if d.Periods != 3 || d.Censored != 3 || d.CensoredElsewhere != 1 || d.Missed != 5 || d.UsageUsec != 160_000 || len(d.Buckets) != 2 ||
		math.Abs(d.Buckets[1].LeCores-0.25) > 1e-9 || d.Buckets[0] != want[0] || d.Buckets[1].Count != 2 || d.PeakCores != 0.25 {
		t.Errorf("= %+v, want 3 measured %v, 3 censored (1 elsewhere), 5 missed, 160ms, peak 0.25", d, want)
	}
	if d.Runnable != nil || d.PeriodAssumed || d.QuotaCores != 0.5 {
		t.Errorf("= %+v", d)
	}
	a.addRunnable(3, false)
	a.addRunnable(9, true)
	a.addRunnable(3, false)
	if r := a.snapshot(time.Unix(1, 0)).Runnable; r.Readings != 3 || r.Held != 1 || !reflect.DeepEqual(r.Buckets, []RunnableBucket{{3, 2}}) {
		t.Errorf("threads = %+v, want 3 readings, 1 held and in no bucket", r)
	}
	a.restart(cpuDemandLevel{cgroup: "/a"}, 2)
	if d := a.snapshot(time.Unix(1, 0)); !d.PeriodAssumed || d.Period != 100*ms || d.Epoch != 2 || d.Periods+d.Censored+d.Missed != 0 {
		t.Errorf("with no quota: %+v", d)
	}
}

func TestNextPeriodEnd(t *testing.T) {
	for _, tc := range [][4]time.Duration{{0, 30, 100, 30}, {30, 30, 100, 130}, {29, 30, 100, 30}, {131, 30, 100, 230}, {10, 95, 100, 95}} {
		if got := nextPeriodEnd(tc[0], tc[1], tc[2]); got != tc[3] {
			t.Errorf("after %d at phase %d of %d: %d, want %d", tc[0], tc[1], tc[2], got, tc[3])
		}
	}
}
