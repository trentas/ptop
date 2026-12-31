//go:build !linux

package collector

// PathClassesOf is Linux's.
func PathClassesOf(int) map[string]uint8 { return nil }
