//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"maps"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// attachTracing attaches a tracing program of coll, whose spec is given. A kernel
// before 5.13 or so takes a fentry or fexit program once: detached, it answers ENOENT
// from then on. There a copy is loaded in its place, on the same maps. Not to be called
// while another reads coll.Programs.
func attachTracing(coll *ebpf.Collection, spec *ebpf.CollectionSpec, name string) (link.Link, error) {
	l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
	if !errors.Is(err, os.ErrNotExist) {
		return l, err
	}
	one := spec.Copy()
	maps.DeleteFunc(one.Programs, func(n string, _ *ebpf.ProgramSpec) bool { return n != name })
	again, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{MapReplacements: coll.Maps})
	if err != nil {
		return nil, fmt.Errorf("load it again: %w", err)
	}
	defer again.Close()
	if l, err = link.AttachTracing(link.TracingOptions{Program: again.Programs[name]}); err != nil {
		return nil, err
	}
	_ = coll.Programs[name].Close()
	coll.Programs[name] = again.DetachProgram(name)
	return l, nil
}
