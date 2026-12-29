package bpf

// InotifyHeld is a descriptor of an inotify instance, as programs/inotify.bpf.c
// writes it.
type InotifyHeld struct {
	Instance uint64 // tells one from another
	Cgroup   uint64
	Tid, FD  uint32          // the thread, as the machine numbers it
	Levels   [4]InotifyLevel // the user it is counted against, and those of the namespaces above
	Deeper   uint32          // not 0: there are more above
	_        uint32
}

// InotifyLevel is one user's counts in one user namespace, and the ceilings there.
type InotifyLevel struct {
	Namespace, UID             uint32 // Namespace 0: there are no more
	Instances, Watches         uint64
	MostInstances, MostWatches uint64
}
