package bpf

// UnlinkedFile is a descriptor of a deleted file, as programs/unlinked.bpf.c writes it.
type UnlinkedFile struct {
	Cgroup   uint64
	Pid, Tid uint32 // as the machine numbers them
	FD       uint32
	_        uint32
}
