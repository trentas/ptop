//go:build linux && ebpf && amd64

package bpf

// Compiled eBPF objects for amd64.
//
// They are selected by build tag rather than by a path the release swaps
// between builds, because goreleaser builds both architectures from one
// working tree in one run (#123). BPF bytecode is portable; the pt_regs
// offsets bpf_tracing.h bakes into it are not, so an object built for the
// wrong architecture loads, verifies, attaches — and reads every uprobe
// argument from the wrong register.
//
// Build them with `make gen GOARCH=amd64`, on a host of that architecture:
// the asm/ headers have to match __TARGET_ARCH_*, and that mismatch failing to
// compile is what keeps this honest.

import _ "embed"

//go:embed programs/obj/amd64/calib.bpf.o
var calibBPFObj []byte

//go:embed programs/obj/amd64/cpu.bpf.o
var cpuBPFObj []byte

//go:embed programs/obj/amd64/cpuprof.bpf.o
var cpuprofBPFObj []byte

//go:embed programs/obj/amd64/futex.bpf.o
var futexBPFObj []byte

//go:embed programs/obj/amd64/goalloc.bpf.o
var goallocBPFObj []byte

//go:embed programs/obj/amd64/gopause.bpf.o
var gopauseBPFObj []byte

//go:embed programs/obj/amd64/heap.bpf.o
var heapBPFObj []byte

//go:embed programs/obj/amd64/io.bpf.o
var ioBPFObj []byte

//go:embed programs/obj/amd64/jvmpause.bpf.o
var jvmpauseBPFObj []byte

//go:embed programs/obj/amd64/memory.bpf.o
var memoryBPFObj []byte

//go:embed programs/obj/amd64/network.bpf.o
var networkBPFObj []byte

//go:embed programs/obj/amd64/dns.bpf.o
var dnsBPFObj []byte

//go:embed programs/obj/amd64/resolver.bpf.o
var resolverBPFObj []byte

//go:embed programs/obj/amd64/startup.bpf.o
var startupBPFObj []byte

//go:embed programs/obj/amd64/tlsmeta.bpf.o
var tlsMetaBPFObj []byte

//go:embed programs/obj/amd64/tlsverify.bpf.o
var tlsVerifyBPFObj []byte

//go:embed programs/obj/amd64/offcpu.bpf.o
var offcpuBPFObj []byte

//go:embed programs/obj/amd64/proc.bpf.o
var procBPFObj []byte

//go:embed programs/obj/amd64/security.bpf.o
var securityBPFObj []byte

//go:embed programs/obj/amd64/signal.bpf.o
var signalBPFObj []byte

//go:embed programs/obj/amd64/syscalls.bpf.o
var syscallsBPFObj []byte

//go:embed programs/obj/amd64/threads.bpf.o
var threadsBPFObj []byte

//go:embed programs/obj/amd64/tls.bpf.o
var tlsBPFObj []byte

//go:embed programs/obj/amd64/waits.bpf.o
var waitsBPFObj []byte

//go:embed programs/obj/amd64/inotify.bpf.o
var inotifyBPFObj []byte

//go:embed programs/obj/amd64/unlinked.bpf.o
var unlinkedBPFObj []byte

//go:embed programs/obj/amd64/node.bpf.o
var nodeBPFObj []byte

//go:embed programs/obj/amd64/nodedns.bpf.o
var nodeDNSBPFObj []byte

//go:embed programs/obj/amd64/nodesyscall.bpf.o
var nodeSyscallBPFObj []byte

//go:embed programs/obj/amd64/nodedisk.bpf.o
var nodeDiskBPFObj []byte

//go:embed programs/obj/amd64/nodedrop.bpf.o
var nodeDropBPFObj []byte

//go:embed programs/obj/amd64/noderunq.bpf.o
var nodeRunqBPFObj []byte

//go:embed programs/obj/amd64/nodestall.bpf.o
var nodeStallBPFObj []byte

//go:embed programs/obj/amd64/nodeblock.bpf.o
var nodeBlockBPFObj []byte

//go:embed programs/obj/amd64/nodecred.bpf.o
var nodeCredBPFObj []byte

//go:embed programs/obj/amd64/drops.bpf.o
var dropsBPFObj []byte

//go:embed programs/obj/amd64/dbclient.bpf.o
var dbClientBPFObj []byte
