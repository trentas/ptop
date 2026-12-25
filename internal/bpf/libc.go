package bpf

import "strings"

// isLibc matches the basename of a mapped glibc or musl C library: libc.so.6,
// libc-2.31.so, ld-musl-x86_64.so.1. A program can carry the name of the libc it
// was built for (app-linux-musl), and another library can begin as this one does
// (libc-client.so), so nothing looser will do.
func isLibc(base string) bool {
	return strings.HasPrefix(base, "libc.so") || strings.HasPrefix(base, "libc-2.") ||
		strings.HasPrefix(base, "ld-musl-") || strings.HasPrefix(base, "libc.musl-")
}
