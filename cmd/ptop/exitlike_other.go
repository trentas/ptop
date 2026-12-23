//go:build !linux

package main

import "os"

// exitLike: `ptop -- <command>` runs on Linux only (#226), so elsewhere there
// is no command whose status to pass on.
func exitLike(ps *os.ProcessState) { os.Exit(ps.ExitCode()) }
