package bpf

// The class of a failed path call's path (#242), as syscalls.bpf.c keys it:
// PATH_CLASS_* in the key's class byte, with SyscallErrPath in its flags.
// Build-tag-free, so the collector's table is tested on any host.
const (
	PathClassUnclassified = 0 // relative, unreadable, or no entry covers it
	PathClassSystem       = 1
	PathClassVolume       = 2
	PathClassOther        = 3

	// PathClassLen is the trie key's path size, the largest an LPM trie takes.
	// A path is classed by its first PathClassLen-1 bytes, and a prefix longer
	// than that cannot be written.
	PathClassLen = 256
)

// SyscallErrPath is the key's flag for a path call: its class byte is a
// PathClass*, not an fd class.
const SyscallErrPath = 2

// PathClassName names a PathClass*.
func PathClassName(c uint8) string {
	switch c {
	case PathClassSystem:
		return "system"
	case PathClassVolume:
		return "volume"
	case PathClassOther:
		return "other"
	default:
		return "unclassified"
	}
}
