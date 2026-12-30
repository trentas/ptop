//go:build linux && ebpf

package bpf

import (
	"errors"
	"io"
	"testing"

	"github.com/cilium/ebpf/ringbuf"
)

// A reader takes any error but io.EOF for a bad record and reads on, so a tracer
// with no ring must answer io.EOF: anything else is a loop that never ends.
func TestATracerWithoutARingIsAtItsEnd(t *testing.T) {
	var rec ringbuf.Record
	for name, read := range map[string]func() error{
		"dns":          func() error { return (&DNSTracer{}).ReadRaw(&rec) },
		"goalloc":      func() error { _, err := (&GoAllocTracer{}).Next(); return err },
		"heap":         func() error { _, err := (&HeapTracer{}).Next(); return err },
		"io":           func() error { _, err := (&IOTracer{}).Next(); return err },
		"io fs events": func() error { _, err := (&IOTracer{}).NextFSEvent(); return err },
		"network":      func() error { _, err := (&NetTracer{}).NextError(); return err },
		"proc":         func() error { _, err := (&ProcTracer{}).Next(); return err },
		"resolver":     func() error { return (&ResolverTracer{}).ReadRaw(&rec) },
		"security":     func() error { _, err := (&SecurityTracer{}).Next(); return err },
		"signal":       func() error { _, err := (&SignalTracer{}).Next(); return err },
		"tls":          func() error { _, err := (&TLSTracer{}).Next(); return err },
		"tls raw":      func() error { return (&TLSTracer{}).ReadRaw(&rec) },
		"tlsmeta":      func() error { return (&TLSMetaTracer{}).ReadRaw(&rec) },
	} {
		if err := read(); !errors.Is(err, io.EOF) {
			t.Errorf("%s: %v, want io.EOF", name, err)
		}
	}
}
