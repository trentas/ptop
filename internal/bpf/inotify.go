//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// InotifyReader reads who holds inotify instances, and the kernel's counts against
// the two ceilings (programs/inotify.bpf.c, #231). It attaches to nothing that fires:
// the program runs only as Read walks the machine's descriptors.
type InotifyReader struct{ coll *ebpf.Collection }

// OpenInotifyReader loads the iterator.
func OpenInotifyReader() (*InotifyReader, error) {
	if len(inotifyBPFObj) == 0 {
		return nil, errors.New("inotify: no compiled object for this architecture")
	}
	spec, _, err := loadCollectionSpec(inotifyBPFObj, "inotify")
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load the inotify iterator: %w", err)
	}
	return &InotifyReader{coll}, nil
}

// Read returns a record for each descriptor that is an inotify instance: one that
// two processes hold is in two.
func (r *InotifyReader) Read() ([]InotifyHeld, error) {
	it, err := link.AttachIter(link.IterOptions{Program: r.coll.Programs["inotify_held"]})
	if err != nil {
		return nil, fmt.Errorf("attach the inotify iterator: %w", err)
	}
	defer it.Close()
	rc, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("open the inotify iterator: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read the inotify iterator: %w", err)
	}
	return decodeRecords[InotifyHeld](data, "inotify")
}

// Close unloads the program.
func (r *InotifyReader) Close() error {
	r.coll.Close()
	return nil
}
