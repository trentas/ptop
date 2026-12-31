//go:build linux && ebpf

package bpf

import (
	"errors"

	"github.com/cilium/ebpf"
)

// takeElem reads a hash map's row as it goes: a run may have counted since it was last read.
// In one step from Linux 5.14, and in two before, which can miss what is counted between them.
func takeElem(m *ebpf.Map, k, v any) error {
	err := m.LookupAndDelete(k, v)
	if err == nil || errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	if err := m.Lookup(k, v); err != nil {
		return err
	}
	return m.Delete(k)
}
