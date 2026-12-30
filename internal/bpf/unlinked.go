//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// UnlinkedReader reads who holds files that were deleted (programs/unlinked.bpf.c,
// #240). It attaches to nothing that fires: the program runs only as Read walks the
// machine's descriptors.
type UnlinkedReader struct{ coll *ebpf.Collection }

// OpenUnlinkedReader loads the iterator.
func OpenUnlinkedReader() (*UnlinkedReader, error) {
	if len(unlinkedBPFObj) == 0 {
		return nil, errors.New("unlinked: no compiled object for this architecture")
	}
	spec, _, err := loadCollectionSpec(unlinkedBPFObj, "unlinked")
	if err != nil {
		return nil, err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load the iterator of deleted files: %w", err)
	}
	return &UnlinkedReader{coll}, nil
}

// Read returns a record for each descriptor of a deleted file: one that two processes
// hold is in two.
func (r *UnlinkedReader) Read() ([]UnlinkedFile, error) {
	it, err := link.AttachIter(link.IterOptions{Program: r.coll.Programs["unlinked_held"]})
	if err != nil {
		return nil, fmt.Errorf("attach the iterator of deleted files: %w", err)
	}
	defer it.Close()
	rc, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("open the iterator of deleted files: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, fmt.Errorf("read the iterator of deleted files: %w", err)
	}
	return decodeRecords[UnlinkedFile](data, "unlinked")
}

// Close unloads the program.
func (r *UnlinkedReader) Close() error {
	r.coll.Close()
	return nil
}
