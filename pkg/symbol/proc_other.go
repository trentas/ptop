//go:build !linux

package symbol

import "errors"

// Symbolizer is unavailable off Linux: resolving a live process's addresses
// needs /proc/<pid>/maps. The ELF Module core (elf.go) still works everywhere.
type Symbolizer struct {
	// Present so Option (debuginfod.go) type-checks on every platform; the
	// off-ELF source is reached through Symbolize, which does not run here.
	debuginfod *Debuginfod
}

func NewSymbolizer(int, ...Option) (*Symbolizer, error) {
	return nil, errors.New("symbolizer requires /proc (Linux only)")
}

func (*Symbolizer) Symbolize(uint64) Frame   { return Frame{} }
func (*Symbolizer) MappedPath(uint64) string { return "" }
func (*Symbolizer) Close() error             { return nil }
func (*Symbolizer) ProcessBuildID() string   { return "" }
func (*Symbolizer) CFAAt(uint64) (CFA, bool) { return CFA{}, false }

// Unwinder is unavailable off Linux, with the Symbolizer it needs.
type Unwinder struct{}

func (*Symbolizer) NewUnwinder() *Unwinder { return &Unwinder{} }
func (*Unwinder) FramePointersOnly()       {}

// Unwind returns the leaf alone, as a walk that could not go on.
func (*Unwinder) Unwind(r Regs, _ StackMemory, out []uint64) ([]uint64, StackEnd) {
	if r.PC == 0 {
		return out, StackLost
	}
	return append(out, r.PC), StackLost
}
