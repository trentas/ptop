//go:build linux && ebpf

package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// CPUProfiler samples the target's user stacks through a perf_event on every
// online CPU, so the CPU axis can name a function and not only a magnitude
// (#125). See programs/cpuprof.bpf.c for why this sits BESIDE the nanosecond
// axis rather than replacing it: the scheduler measures how much, and sampling
// is the only affordable way to know where.
//
// This is the mechanism #108 retired as an intensity meter, restored for the
// question it was always the right instrument for. The loader is essentially
// the pre-#108 one (perf_event_open per online CPU, PERF_EVENT_IOC_SET_BPF,
// PERF_EVENT_IOC_ENABLE), with the counter replaced by a stack aggregate and
// the requested rate now published beside the achieved one.
//
// Each sample is a ring record carrying the user registers and a copy of the
// top of the stack (#221), which the collector unwinds: see Read.
type CPUProfiler struct {
	coll     *ebpf.Collection
	samples  *ringbuf.Reader // cpuprof_samples
	rate     *ebpf.Map       // cpuprof_rate: per-CPU {fired, hit, lost}
	perfFDs  []int           // one per online CPU
	ncpu     int
	hz       int
	taskRegs bool
	rec      ringbuf.Record
}

// The record's layout, mirrored from struct cpuprof_sample in the C.
const (
	cpuprofPage       = 4096
	cpuprofStackPages = 5
	cpuprofFPDepth    = 32

	cpuprofFKernel = 1
	cpuprofFRegs   = 2
	cpuprofFFP     = 4

	cpuprofOffFlags   = 0
	cpuprofOffCopied  = 4
	cpuprofOffPC      = 8
	cpuprofOffSP      = 16
	cpuprofOffFP      = 24
	cpuprofOffLR      = 32
	cpuprofOffBase    = 40
	cpuprofOffFPBytes = 48
	cpuprofOffFPStack = 56
	cpuprofOffStack   = cpuprofOffFPStack + cpuprofFPDepth*8

	// CPUProfSampleSize is the record's size: what the ring carries per
	// sample.
	CPUProfSampleSize = cpuprofOffStack + cpuprofStackPages*cpuprofPage

	// CPUProfStackCopyBytes is the most stack a sample copies.
	CPUProfStackCopyBytes = cpuprofStackPages * cpuprofPage
)

// cpuProfRateStat mirrors struct cpuprof_rate_stat. Keep byte-for-byte.
type cpuProfRateStat struct {
	Fired uint64
	Hit   uint64
	Lost  uint64
}

// CPUProfSample is one sample: the user registers and the stack copied from
// Base, or, where the registers could not be read, the kernel's
// frame-pointer walk.
type CPUProfSample struct {
	// Kernel: the sample interrupted the CPU in kernel mode (#152).
	Kernel bool
	// Regs: PC, SP, FP and LR are the user registers, and Stack holds the
	// copy. Otherwise FPStack holds the kernel's walk, leaf first.
	Regs           bool
	PC, SP, FP, LR uint64
	Base           uint64
	// Stack aliases the reader's buffer: it is valid until the next Read.
	Stack   []byte
	FPStack []uint64
}

// CPUProfRate is the sampler's own bookkeeping over the whole capture: every
// sample the PMU delivered (Fired, on all CPUs) and the subset that caught the
// target running (Hit).
//
// Fired is what makes the ACHIEVED rate a measurement. #108 established that
// the requested frequency is not the delivered one — in freq mode the kernel
// re-derives the period from what it sees at scheduler ticks, which do not run
// on an idle CPU, so a lightly loaded host delivers 80-90Hz where 100 was
// asked and drifts between windows. Dividing by the requested rate was half of
// what made the old CPU axis wrong; here the requested rate is never divided by
// at all, and the delivered one is reported.
type CPUProfRate struct {
	Fired uint64
	Hit   uint64
	// Lost is the samples of Hit the ring had no room for: counted, with no
	// stack.
	Lost uint64
}

// OpenCPUProfiler attaches the sampler to target at hz samples per second per
// CPU. hz is taken as given — call NormalizeCPUProfHz first if it came from an
// operator.
func OpenCPUProfiler(target Target, hz int) (*CPUProfiler, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	if hz <= 0 {
		return nil, fmt.Errorf("cpuprof: sampling rate %d is not a rate", hz)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit.RemoveMemlock: %w", err)
	}

	spec, _, err := loadCollectionSpec(cpuprofBPFObj, "cpuprof")
	if err != nil {
		return nil, err
	}
	// A kernel-mode sample reads the registers its task saved when the
	// kernel has the helper (5.15+); before, it falls back to the kernel's
	// frame-pointer walk. The probe needs no capability the sampler lacks.
	taskRegs := !noTaskRegsForSelftest &&
		features.HaveProgramHelper(ebpf.PerfEvent, asm.FnGetCurrentTaskBtf) == nil &&
		features.HaveProgramHelper(ebpf.PerfEvent, asm.FnTaskPtRegs) == nil
	if taskRegs {
		if err := spec.Variables["have_task_regs"].Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("cpuprof: set have_task_regs: %w", err)
		}
	}
	// One event per ONLINE cpu, by id — not runtime.NumCPU(), which reports
	// the size of ptop's own affinity mask and would leave the target's time
	// on the rest of the machine unsampled whenever ptop is confined to a
	// cpuset (#108). Ids and not just a count: hot-unplug leaves gaps.
	cpus, err := onlineCPUs()
	if err != nil {
		return nil, err
	}
	ringSize := cpuprofRingBytes(len(cpus), hz)
	if rs, ok := spec.Maps["cpuprof_samples"]; ok {
		rs.MaxEntries = ringSize
	}
	if err := spec.Variables["wake_bytes"].Set(uint64(ringSize / 2)); err != nil {
		return nil, fmt.Errorf("cpuprof: set wake_bytes: %w", err)
	}
	coll, err := newTargetCollection(spec, target, ebpf.CollectionOptions{})
	if err != nil {
		return nil, fmt.Errorf("load cpuprof BPF collection: %w", err)
	}
	p := &CPUProfiler{coll: coll, hz: hz, taskRegs: taskRegs}

	targetMap := coll.Maps["cpuprof_target_pid"]
	if targetMap == nil {
		p.Close()
		return nil, errors.New("cpuprof_target_pid map not found")
	}
	tf, err := resolveTarget(target)
	if err != nil {
		p.Close()
		return nil, err
	}
	if err := writeTargetFilter(coll, targetMap, tf); err != nil {
		p.Close()
		return nil, fmt.Errorf("set cpuprof_target_pid: %w", err)
	}

	p.rate = coll.Maps["cpuprof_rate"]
	ring := coll.Maps["cpuprof_samples"]
	if p.rate == nil || ring == nil {
		p.Close()
		return nil, errors.New("cpuprof_samples / cpuprof_rate map not found")
	}
	if p.samples, err = ringbuf.NewReader(ring); err != nil {
		p.Close()
		return nil, fmt.Errorf("cpuprof: ring reader: %w", err)
	}
	p.samples.SetDeadline(time.Now().Add(cpuprofPoll))

	prog := coll.Programs["handle_cpu_sample"]
	if prog == nil {
		p.Close()
		return nil, errors.New("handle_cpu_sample program not found")
	}

	p.ncpu = len(cpus)
	for _, cpu := range cpus {
		attr := unix.PerfEventAttr{
			Type:        unix.PERF_TYPE_SOFTWARE,
			Config:      unix.PERF_COUNT_SW_CPU_CLOCK,
			Sample:      uint64(hz),
			Sample_type: unix.PERF_SAMPLE_RAW,
			// Sample is a frequency in Hz, not a period in nanoseconds. What
			// the kernel then actually delivers is a separate question, which
			// is why CPUProfRate.Fired exists.
			Bits: unix.PerfBitFreq,
		}
		attr.Size = uint32(unsafe.Sizeof(attr))
		// pid=-1 (any task), cpu=N, group_fd=-1: sample the whole CPU and let
		// pid_is_target() in the program decide. Per-target-thread events
		// would need every thread tracked as it spawns, and would not work at
		// all in cgroup mode, where the point is that no pid is known ahead of
		// time.
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("perf_event_open cpu=%d: %w", cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_SET_BPF, prog.FD()); err != nil {
			unix.Close(fd)
			p.Close()
			return nil, fmt.Errorf("ioctl SET_BPF cpu=%d: %w", cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			unix.Close(fd)
			p.Close()
			return nil, fmt.Errorf("ioctl ENABLE cpu=%d: %w", cpu, err)
		}
		p.perfFDs = append(p.perfFDs, fd)
	}

	return p, nil
}

// Read blocks for the next sample and decodes it into out. out.Stack aliases
// the reader's buffer, valid until the next Read. It returns ErrClosed once
// Close has run, which is how the reader's loop ends.
func (p *CPUProfiler) Read(out *CPUProfSample) error {
	if p == nil || p.samples == nil {
		return ErrClosed
	}
	for {
		err := p.samples.ReadInto(&p.rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// The poll: the records the program did not wake the reader for.
			p.samples.SetDeadline(time.Now().Add(cpuprofPoll))
			continue
		}
		if errors.Is(err, ringbuf.ErrClosed) {
			return ErrClosed
		}
		if err != nil {
			return err
		}
		return decodeCPUProfSample(p.rec.RawSample, out)
	}
}

// cpuprofPoll is how often the reader reads the ring when no record woke it:
// a sample is read at most this long after it was taken.
const cpuprofPoll = 50 * time.Millisecond

// cpuprofRingBytes sizes the ring for a quarter second of samples on every
// CPU, so a reader the half-full wakeup reaches late loses nothing: 4 MiB at
// least, 64 MiB at most, a power of two as the kernel requires.
func cpuprofRingBytes(ncpu, hz int) uint32 {
	want := uint64(ncpu) * uint64(hz) * CPUProfSampleSize / 4
	size := uint64(4 << 20)
	for size < want && size < 64<<20 {
		size <<= 1
	}
	return uint32(size)
}

// ErrClosed: the profiler was closed.
var ErrClosed = errors.New("cpuprof: closed")

// decodeCPUProfSample reads a record laid out as struct cpuprof_sample.
func decodeCPUProfSample(b []byte, out *CPUProfSample) error {
	if len(b) < CPUProfSampleSize {
		return fmt.Errorf("cpuprof: a record of %d bytes, want %d", len(b), CPUProfSampleSize)
	}
	le := binary.LittleEndian
	flags := le.Uint32(b[cpuprofOffFlags:])
	*out = CPUProfSample{
		Kernel:  flags&cpuprofFKernel != 0,
		Regs:    flags&cpuprofFRegs != 0,
		FPStack: out.FPStack[:0],
	}
	if out.Regs {
		copied := le.Uint32(b[cpuprofOffCopied:])
		if copied > CPUProfStackCopyBytes {
			copied = CPUProfStackCopyBytes
		}
		out.PC = le.Uint64(b[cpuprofOffPC:])
		out.SP = le.Uint64(b[cpuprofOffSP:])
		out.FP = le.Uint64(b[cpuprofOffFP:])
		out.LR = le.Uint64(b[cpuprofOffLR:])
		out.Base = le.Uint64(b[cpuprofOffBase:])
		out.Stack = b[cpuprofOffStack : cpuprofOffStack+int(copied)]
	}
	if flags&cpuprofFFP != 0 {
		n := int(le.Uint32(b[cpuprofOffFPBytes:])) / 8
		if n > cpuprofFPDepth {
			n = cpuprofFPDepth
		}
		for i := 0; i < n; i++ {
			a := le.Uint64(b[cpuprofOffFPStack+8*i:])
			if a == 0 {
				break
			}
			out.FPStack = append(out.FPStack, a)
		}
	}
	return nil
}

// TaskRegs says whether a kernel-mode sample reads the registers its task
// saved (5.15+), rather than the kernel's frame-pointer walk.
func (p *CPUProfiler) TaskRegs() bool { return p != nil && p.taskRegs }

// Rate returns the sampler's cumulative delivery counts, summed over CPUs. The
// collector turns the delta into the achieved per-CPU frequency.
func (p *CPUProfiler) Rate() (CPUProfRate, error) {
	if p == nil || p.rate == nil {
		return CPUProfRate{}, errors.New("profiler not initialized")
	}
	var key uint32
	var perCPU []cpuProfRateStat
	if err := p.rate.Lookup(&key, &perCPU); err != nil {
		return CPUProfRate{}, err
	}
	var r CPUProfRate
	for _, s := range perCPU {
		r.Fired += s.Fired
		r.Hit += s.Hit
		r.Lost += s.Lost
	}
	return r, nil
}

// RequestedHz is the per-CPU rate the sampler asked the kernel for. It is
// reported beside the achieved rate and never divided by — see CPUProfRate.
func (p *CPUProfiler) RequestedHz() int {
	if p == nil {
		return 0
	}
	return p.hz
}

// NumCPU is how many CPUs the sampler opened an event on — the divisor that
// turns Fired into a per-CPU frequency.
func (p *CPUProfiler) NumCPU() int {
	if p == nil {
		return 0
	}
	return p.ncpu
}

func (p *CPUProfiler) Close() error {
	if p == nil {
		return nil
	}
	for _, fd := range p.perfFDs {
		_ = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_DISABLE, 0)
		_ = unix.Close(fd)
	}
	p.perfFDs = nil
	if p.samples != nil {
		_ = p.samples.Close()
	}
	if p.coll != nil {
		p.coll.Close()
		p.coll = nil
		p.rate = nil
	}
	return nil
}

// noTaskRegsForSelftest makes a kernel-mode sample take the kernel's
// frame-pointer walk, as on a kernel without bpf_task_pt_regs.
var noTaskRegsForSelftest bool

// NoTaskRegsForSelftest is that, for the selftest's control.
func NoTaskRegsForSelftest(on bool) { noTaskRegsForSelftest = on }
