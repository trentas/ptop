package tui

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/trentas/ptop/pkg/collector"
)

const hostile = "a\x1b]0;owned\x07\x1b[2J\x1b[8mb\nc\u202e\u009b\xff"

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"":                      "",
		"/var/log/app.log":      "/var/log/app.log",
		"/srv/ação/日本.txt":      "/srv/ação/日本.txt",
		`C:\x1b`:                `C:\x1b`,
		"\x1b[2J":               `\x1b[2J`,
		"two\nlines\tand\r\x7f": `two\nlines\tand\x0d\x7f`,
		"\u009b2J":              `\x9b2J`,
		"abc\u202etxt":          `abc\u202etxt`,
		"\xff\xfe":              `\xff\xfe`,
		"\U000e0001":            `\U000e0001`,
	} {
		if got := printable(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// fill puts text in every string a value can hold, two deep in each list.
func fill(v reflect.Value, text string, depth int) {
	if depth > 8 {
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(text)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), text, depth+1)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fill(v.Field(i), text, depth+1)
			}
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			fill(v.Index(i), text, depth+1)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := 0; i < 2; i++ {
			fill(v.Index(i), text, depth+1)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k, text, depth+1)
		fill(e, text, depth+1)
		v.SetMapIndex(k, e)
	}
}

// texts is every string in a value.
func texts(v reflect.Value, out *[]string) {
	switch v.Kind() {
	case reflect.String:
		*out = append(*out, v.String())
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			texts(v.Elem(), out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				texts(v.Field(i), out)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			texts(v.Index(i), out)
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			texts(it.Key(), out)
			texts(it.Value(), out)
		}
	}
}

func TestEveryValueOffTheBusIsPrintable(t *testing.T) {
	for _, v := range []interface{}{
		[]collector.FDEntry{}, collector.FDEvent{}, []collector.ThreadInfo{}, []collector.NetConn{}, collector.NetError{},
		collector.TimelineEvent{}, collector.IOEBPFSnapshot{}, collector.HeapStats{}, collector.Waits{}, collector.OffCPU{},
		collector.ProcLifecycleEvent{}, collector.SignalEvent{}, collector.ProbeChange{}, []collector.LockEntry{}, []collector.SyscallEvent{},
	} {
		p := reflect.New(reflect.TypeOf(v))
		fill(p.Elem(), hostile, 0)
		raw := p.Elem().Interface()
		msg := busMsg(raw)
		if msg == nil {
			t.Errorf("%T is not a message", v)
			continue
		}
		var got, kept []string
		texts(reflect.ValueOf(msg), &got)
		texts(reflect.ValueOf(raw), &kept)
		if len(got) == 0 {
			t.Errorf("%T: no text in it", v)
		}
		for _, s := range got {
			if s != printable(hostile) {
				t.Errorf("%T: %q", v, s)
				break
			}
		}
		for _, s := range kept {
			if s != hostile {
				t.Errorf("%T: the value the bus shares was changed: %q", v, s)
				break
			}
		}
	}
}

func TestAValueWithNothingToCleanIsTheSame(t *testing.T) {
	v := []collector.FDEntry{{Desc: "/var/log/app.log"}}
	if got := printableValue(v).([]collector.FDEntry); &got[0] != &v[0] {
		t.Error("copied")
	}
	if printableValue(nil) != nil {
		t.Error("nil")
	}
	at := time.Now()
	if ev := printableValue(collector.TimelineEvent{Timestamp: at, Message: "\x1b"}).(collector.TimelineEvent); !ev.Timestamp.Equal(at) || ev.Message != `\x1b` {
		t.Errorf("%+v", ev)
	}
}

func TestAHostileNameDrawsNoEscape(t *testing.T) {
	m := NewModel(Config{})
	m.Width, m.Height = 160, 50
	for _, v := range []interface{}{
		collector.TimelineEvent{Timestamp: time.Now(), Category: "io", Message: "open " + hostile},
		[]collector.FDEntry{{FD: 3, Type: "file", Desc: hostile}},
		[]collector.ThreadInfo{{TID: 1, Name: hostile}},
	} {
		next, _ := m.Update(busMsg(v))
		m = next.(Model)
	}
	for tab := 0; tab < TabCount; tab++ {
		m.ActiveTab = tab
		out := m.renderFrame()
		if strings.Contains(out, "\x1b]") || strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x07") || strings.Contains(out, "\u202e") {
			t.Errorf("F%d: an escape of the target's reached the terminal", tab+1)
		}
		if h := lipgloss.Height(out); h > m.Height {
			t.Errorf("F%d: %d rows of %d", tab+1, h, m.Height)
		}
	}
}

func BenchmarkPrintableValue(b *testing.B) {
	v := make([]collector.NetConn, 500)
	for i := range v {
		v[i] = collector.NetConn{Type: "TCP", Local: "10.0.0.1:43210", Remote: "10.0.0.2:443", State: "ESTABLISHED"}
	}
	b.ReportAllocs()
	for b.Loop() {
		printableValue(v)
	}
}
