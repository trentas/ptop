//go:build linux && ebpf

package bpf

import (
	"errors"
	"fmt"
	"io"
	"os"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// RunnableReader counts a cgroup's runnable threads each time it is read
// (programs/cpudemand.bpf.c, #223). It attaches to nothing that fires.
type RunnableReader struct {
	coll *ebpf.Collection
	link int
}

// OpenRunnableReader loads the iterator.
func OpenRunnableReader() (*RunnableReader, error) {
	if len(cpudemandBPFObj) == 0 {
		return nil, errors.New("no compiled object for this architecture")
	}
	spec, _, err := loadCollectionSpec(cpudemandBPFObj, "cpudemand")
	if err != nil {
		return nil, err
	}
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("read the kernel's BTF: %w", err)
	}
	percpu, err := cfsRQPerCPU(kernel)
	if err != nil {
		return nil, err
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	for name, v := range map[string]uint32{"nr_cpus": uint32(cpus), "percpu_cfs_rq": percpu} {
		if err := spec.Variables[name].Set(v); err != nil {
			return nil, err
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load the cgroup iterator (Linux %s+): %w", RunnableMinKernel, err)
	}
	return &RunnableReader{coll: coll, link: -1}, nil
}

// cfsRQPerCPU is 1 where task_group.cfs_rq is a per-CPU pointer, 0 where it is an
// array of pointers.
func cfsRQPerCPU(kernel *btf.Spec) (uint32, error) {
	var tg *btf.Struct
	if err := kernel.TypeByName("task_group", &tg); err != nil {
		return 0, fmt.Errorf("the kernel's task_group: %w", err)
	}
	for _, m := range tg.Members {
		if m.Name != "cfs_rq" {
			continue
		}
		p, ok := btf.As[*btf.Pointer](m.Type)
		if !ok {
			break
		}
		if _, ok := btf.As[*btf.Pointer](p.Target); ok {
			return 0, nil
		}
		return 1, nil
	}
	return 0, errors.New("the kernel's task_group has no cfs_rq")
}

// Watch links the iterator to the cgroup at dir, in place of the one before.
func (r *RunnableReader) Watch(dir string) error {
	r.unlink()
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	// union bpf_iter_link_info's cgroup: order, cgroup_fd, cgroup_id.
	info := &[iterLinkInfoSz / 4]uint32{1, uint32(f.Fd())} // BPF_CGROUP_ITER_SELF_ONLY
	fd, err := linkIter(r.coll.Programs["cgroup_runnable"], info)
	if err != nil {
		return fmt.Errorf("link the cgroup iterator to %s: %w", dir, err)
	}
	r.link = fd
	return nil
}

// Read counts the threads now.
func (r *RunnableReader) Read() (RunnableReading, error) {
	if r.link < 0 {
		return RunnableReading{}, errors.New("no cgroup watched")
	}
	rc, err := openIterLink(r.link)
	if err != nil {
		return RunnableReading{}, err
	}
	defer rc.Close()
	var rec RunnableReading
	_, err = io.ReadFull(rc, unsafe.Slice((*byte)(unsafe.Pointer(&rec)), unsafe.Sizeof(rec)))
	return rec, err
}

func (r *RunnableReader) unlink() {
	if r.link >= 0 {
		_ = unix.Close(r.link)
		r.link = -1
	}
}

// Close unlinks and unloads the program.
func (r *RunnableReader) Close() error {
	r.unlink()
	r.coll.Close()
	return nil
}
