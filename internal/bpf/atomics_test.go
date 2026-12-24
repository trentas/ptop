//go:build linux && ebpf

package bpf

import (
	"testing"

	"github.com/cilium/ebpf/asm"
)

// The kernel floor is 5.8, and before 5.12 the only atomic BPF has is an
// addition that returns nothing. One other atomic makes its whole object fail
// to load there. The compiler decides which one it emits: by its instruction
// set (-mcpu, pinned in the Makefile), and by rewriting an addition whose
// operand it can see through (ATOMIC_ADD in target.bpf.h). The kernel matrix's
// 5.10 found both (#219).
func TestObjectsUseNoFetchingAtomics(t *testing.T) {
	for obj, spec := range loadCompiled(t) {
		for name, p := range spec.Programs {
			for i, ins := range p.Instructions {
				if ins.OpCode.Class() != asm.StXClass || ins.OpCode.Mode() != asm.AtomicMode {
					continue
				}
				if op := ins.OpCode.AtomicOp(); op != asm.AddAtomic {
					t.Errorf("%s: %s, instruction %d: %v needs Linux 5.12", obj, name, i, op)
				}
			}
		}
	}
}
