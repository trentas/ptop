package tui

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// The target chooses its files' names, its threads' and its own, and a peer some
// of the rest. Drawn as they are, an escape sequence in one of them is a command
// to the terminal, which is often root's. So every text is made printable where
// it enters the Model: what is not a character to show is drawn as its escape.

// printable is s with every rune that is not one to show, or that is no UTF-8,
// written as Go escapes it: ESC is \x1b, a new line \n. Those that turn the
// direction of the text (U+202E) are among them.
func printable(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] >= 0x7f {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += n
	}
	return b.String()
}

// printableValue is a collector's value with every string in it printable. A
// value is shared with the bus's other consumers, so what changes is a copy, and
// one with nothing to change is returned as it came.
func printableValue(v interface{}) interface{} {
	if v == nil {
		return nil
	}
	out, changed := printableIn(reflect.ValueOf(v))
	if !changed {
		return v
	}
	return out.Interface()
}

func printableIn(v reflect.Value) (reflect.Value, bool) {
	if !holdsText(v.Type()) {
		return v, false
	}
	var out reflect.Value // made at the first change
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		p := printable(s)
		if p == s {
			return v, false
		}
		out = reflect.New(v.Type()).Elem()
		out.SetString(p)
	case reflect.Pointer:
		if v.IsNil() {
			return v, false
		}
		e, changed := printableIn(v.Elem())
		if !changed {
			return v, false
		}
		out = reflect.New(v.Type().Elem())
		out.Elem().Set(e)
	case reflect.Interface:
		if v.IsNil() {
			return v, false
		}
		e, changed := printableIn(v.Elem())
		if !changed {
			return v, false
		}
		out = reflect.New(v.Type()).Elem()
		out.Set(e)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if !v.Type().Field(i).IsExported() {
				continue
			}
			if f, changed := printableIn(v.Field(i)); changed {
				if !out.IsValid() {
					out = reflect.New(v.Type()).Elem()
					out.Set(v)
				}
				out.Field(i).Set(f)
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if e, changed := printableIn(v.Index(i)); changed {
				if !out.IsValid() {
					if v.Kind() == reflect.Slice {
						out = reflect.MakeSlice(v.Type(), v.Len(), v.Len())
						reflect.Copy(out, v)
					} else {
						out = reflect.New(v.Type()).Elem()
						out.Set(v)
					}
				}
				out.Index(i).Set(e)
			}
		}
	case reflect.Map:
		dirty := false
		for it := v.MapRange(); it.Next() && !dirty; {
			_, k := printableIn(it.Key())
			_, e := printableIn(it.Value())
			dirty = k || e
		}
		if !dirty {
			return v, false
		}
		out = reflect.MakeMapWithSize(v.Type(), v.Len())
		for it := v.MapRange(); it.Next(); {
			k, _ := printableIn(it.Key())
			e, _ := printableIn(it.Value())
			out.SetMapIndex(k, e)
		}
	}
	if !out.IsValid() {
		return v, false
	}
	return out, true
}

var textTypes sync.Map // reflect.Type → whether a value of it can hold a string

// holdsText spares the walk of what is numbers alone, as a histogram.
func holdsText(t reflect.Type) bool {
	if known, ok := textTypes.Load(t); ok {
		return known.(bool)
	}
	textTypes.Store(t, true) // for a type that holds itself
	has := false
	switch t.Kind() {
	case reflect.String, reflect.Interface:
		has = true
	case reflect.Pointer, reflect.Slice, reflect.Array:
		has = holdsText(t.Elem())
	case reflect.Map:
		has = holdsText(t.Key()) || holdsText(t.Elem())
	case reflect.Struct:
		for i := 0; i < t.NumField() && !has; i++ {
			has = t.Field(i).IsExported() && holdsText(t.Field(i).Type)
		}
	}
	textTypes.Store(t, has)
	return has
}
