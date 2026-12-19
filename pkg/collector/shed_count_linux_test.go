//go:build linux

package collector

import (
	"reflect"
	"testing"
)

// What publish sheds is counted by channel and type (#272): a flood that
// overruns the per-occurrence share, and a snapshot that meets a full queue.
func TestPublishCountsWhatItSheds(t *testing.T) {
	ch := make(chan interface{}, 64)
	defer forgetShed(ch)
	gen := ShedGeneration()
	for i := 0; i < 1000; i++ {
		publish(ch, FSEvent{Op: "deleted"})
	}
	for i := 0; i < 20; i++ {
		publish(ch, IOWaitSample{Pct: 1})
	}
	got := make(map[reflect.Type]uint64)
	shedOf(ch, got)
	limit := uint64(perOccurrenceLimitOf(64))
	if n := got[reflect.TypeOf(FSEvent{})]; n != 1000-limit {
		t.Errorf("FSEvent shed %d, want %d: every one past the share", n, 1000-limit)
	}
	// 16 slots were left for snapshots; the other 4 met a full queue.
	if n := got[reflect.TypeOf(IOWaitSample{})]; n != 4 {
		t.Errorf("IOWaitSample shed %d, want 4", n)
	}
	if ShedGeneration() == gen {
		t.Error("the generation did not move")
	}
	if len(ch) != 64 {
		t.Errorf("%d queued, want a full queue", len(ch))
	}
}

// Set.Shed sums a probe's collectors, names each by its probe, and forgets
// them once asked.
func TestSetShedByProbe(t *testing.T) {
	wait, thr, fd := make(chan interface{}, 1), make(chan interface{}, 1), make(chan interface{}, 1)
	s := &Set{
		IOWait:       &IOWaitCollector{ch: wait},
		IOThroughput: &IOThroughputCollector{ch: thr},
		FD:           &FDCollector{ch: fd},
	}
	for _, ch := range []chan interface{}{wait, thr} {
		publish(ch, IOWaitSample{})
		publish(ch, IOWaitSample{}) // shed: the queue holds one
	}
	publish(fd, FDEvent{})
	publish(fd, FDEvent{})
	publish(fd, FDEvent{})
	got := s.Shed()
	want := []ShedCount{
		{Probe: SubsystemFD, Type: reflect.TypeOf(FDEvent{}), Count: 2},
		{Probe: SubsystemIO, Type: reflect.TypeOf(IOWaitSample{}), Count: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Shed() = %+v, want %+v", got, want)
	}
	s.forgetShed()
	if got := s.Shed(); len(got) != 0 {
		t.Errorf("after forgetShed: %+v, want nothing", got)
	}
}

// Every collector field of Set is named for Shed: one left out would shed
// uncounted, which is the gap #272 closed.
func TestSetNamesEveryCollector(t *testing.T) {
	s := &Set{}
	v := reflect.ValueOf(s).Elem()
	collector := reflect.TypeOf((*Collector)(nil)).Elem()
	fields := 0
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.Pointer && f.Type().Implements(collector) && f.CanSet() {
			f.Set(reflect.New(f.Type().Elem()))
			fields++
		}
	}
	if n := len(s.named()); n != fields {
		t.Errorf("named() has %d collectors, Set has %d collector fields", n, fields)
	}
	if n := len(s.Collectors()); n != fields {
		t.Errorf("Collectors() has %d, Set has %d collector fields", n, fields)
	}
}
