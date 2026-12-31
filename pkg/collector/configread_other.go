//go:build !unix

package collector

import "io/fs"

// fileIno has no inode to give here.
func fileIno(fs.FileInfo) (uint64, bool) { return 0, false }

// PathClassesOf is Linux's.
func PathClassesOf(int) map[string]uint8 { return nil }
