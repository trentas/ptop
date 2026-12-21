//go:build unix

package collector

import (
	"io/fs"
	"syscall"
)

// fileIno is a stat's inode number.
func fileIno(fi fs.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Ino), true
}
