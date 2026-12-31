package bpf

// RunnableReading is a cgroup's runnable threads at one moment, as
// programs/cpudemand.bpf.c writes it (#223).
type RunnableReading struct {
	Threads  uint32 // running or waiting for a CPU, the subtree's
	HeldCPUs uint32 // CPUs where a quota of its own, or of a level above, holds it back
	HasGroup uint32 // 0: the cpu controller is not enabled there, and nothing was counted
	_        uint32
}

// RunnableMinKernel is the first kernel that links an iterator to one cgroup.
const RunnableMinKernel = "6.1"
