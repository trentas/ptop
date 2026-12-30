package bpf

import (
	"bytes"
	"encoding/binary"
)

// The calibration's process (#379): a program of a few instructions, written
// here by hand, that ptop runs from memory and puts the calibration's probe on.
// What a trap does wrong there ends that process, and ptop goes on without a
// trap cost. ptop's own functions carried the probe until the CPU ran, once, what
// was not the probed instruction, and the Go runtime died of the stack it left.
//
// It has no Go in it and no libc. It reads a byte, calls one of two functions
// calibrationCalls times, writes its own thread's CPU clock from before and
// after, and begins again; at the end of its input it exits.
//
// Both functions are at the start of the code, where their offsets are plain:
//
//	0x00  the first instruction of most functions: the CPU steps over it, which
//	      is a second trap
//	0x10  what a Go function has past its stack check (goBodyAt), as mallocgc
//	      does: the kernel runs the push of amd64 itself; arm64's is stepped
//	0x20  where the process starts

const (
	calibrationCalls = 20_000

	calibEntryOff = 0x00
	calibBodyOff  = 0x10
	calibStartOff = 0x20

	calibBase    = 0x400000
	calibHeaders = 64 + 2*56 // the ELF header and two program headers
)

var calibAMD64 = []byte{
	0x48, 0xff, 0xc0, // inc rax
	0xc3, // ret
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0x55,             // push rbp
	0x48, 0x89, 0xe5, // mov rbp, rsp
	0x5d, // pop rbp
	0xc3, // ret
	0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
	0x48, 0x83, 0xec, 0x40, // sub rsp, 64
	// next:
	0x31, 0xc0, // xor eax, eax (read)
	0x31, 0xff, // xor edi, edi
	0x48, 0x89, 0xe6, // mov rsi, rsp
	0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
	0x0f, 0x05, // syscall
	0x48, 0x83, 0xf8, 0x01, // cmp rax, 1
	0x75, 0x5d, // jne exit
	0xb8, 0xe4, 0x00, 0x00, 0x00, // mov eax, 228 (clock_gettime)
	0xbf, 0x03, 0x00, 0x00, 0x00, // mov edi, 3 (CLOCK_THREAD_CPUTIME_ID)
	0x48, 0x8d, 0x74, 0x24, 0x10, // lea rsi, [rsp+16]
	0x0f, 0x05, // syscall
	0xbb, 0x20, 0x4e, 0x00, 0x00, // mov ebx, 20000 (calibrationCalls)
	0x80, 0x3c, 0x24, 0x00, // cmp byte ptr [rsp], 0
	0x75, 0x0b, // jne second
	0xe8, 0xa7, 0xff, 0xff, 0xff, // first: call 0x00
	0xff, 0xcb, // dec ebx
	0x75, 0xf7, // jne first
	0xeb, 0x09, // jmp done
	0xe8, 0xac, 0xff, 0xff, 0xff, // second: call 0x10
	0xff, 0xcb, // dec ebx
	0x75, 0xf7, // jne second
	0xb8, 0xe4, 0x00, 0x00, 0x00, // done: mov eax, 228
	0xbf, 0x03, 0x00, 0x00, 0x00, // mov edi, 3
	0x48, 0x8d, 0x74, 0x24, 0x20, // lea rsi, [rsp+32]
	0x0f, 0x05, // syscall
	0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (write)
	0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
	0x48, 0x8d, 0x74, 0x24, 0x10, // lea rsi, [rsp+16]
	0xba, 0x20, 0x00, 0x00, 0x00, // mov edx, 32
	0x0f, 0x05, // syscall
	0x48, 0x83, 0xf8, 0x20, // cmp rax, 32
	0x74, 0x8f, // je next
	0xb8, 0xe7, 0x00, 0x00, 0x00, // exit: mov eax, 231 (exit_group)
	0x31, 0xff, // xor edi, edi
	0x0f, 0x05, // syscall
}

var calibARM64 = []uint32{
	0x91000400, // add x0, x0, #1
	0xd65f03c0, // ret
	0xd503201f, 0xd503201f,
	0xf81e0ffe, // str x30, [sp, #-32]!
	0xf84207fe, // ldr x30, [sp], #32
	0xd65f03c0, // ret
	0xd503201f,
	0xd10103ff, // sub sp, sp, #64
	0xd28007e8, // next: mov x8, #63 (read)
	0xd2800000, // mov x0, #0
	0x910003e1, // mov x1, sp
	0xd2800022, // mov x2, #1
	0xd4000001, // svc #0
	0xf100041f, // cmp x0, #1
	0x54000341, // b.ne exit
	0xd2800e28, // mov x8, #113 (clock_gettime)
	0xd2800060, // mov x0, #3 (CLOCK_THREAD_CPUTIME_ID)
	0x910043e1, // add x1, sp, #16
	0xd4000001, // svc #0
	0x5289c413, // mov w19, #20000 (calibrationCalls)
	0x394003f4, // ldrb w20, [sp]
	0x350000b4, // cbnz w20, second
	0x97ffffe9, // first: bl 0x00
	0x71000673, // subs w19, w19, #1
	0x54ffffc1, // b.ne first
	0x14000004, // b done
	0x97ffffe9, // second: bl 0x10
	0x71000673, // subs w19, w19, #1
	0x54ffffc1, // b.ne second
	0xd2800e28, // done: mov x8, #113
	0xd2800060, // mov x0, #3
	0x910083e1, // add x1, sp, #32
	0xd4000001, // svc #0
	0xd2800808, // mov x8, #64 (write)
	0xd2800020, // mov x0, #1
	0x910043e1, // add x1, sp, #16
	0xd2800402, // mov x2, #32
	0xd4000001, // svc #0
	0xf100801f, // cmp x0, #32
	0x54fffc20, // b.eq next
	0xd2800bc8, // exit: mov x8, #94 (exit_group)
	0xd2800000, // mov x0, #0
	0xd4000001, // svc #0
}

// calibOffset is where in the file the probed instruction is.
func calibOffset(goBody bool) uint64 {
	if goBody {
		return calibHeaders + calibBodyOff
	}
	return calibHeaders + calibEntryOff
}

// calibELF is the process's executable: the headers and the code, in one
// segment. Not ok for an architecture there is no code for.
func calibELF(goarch string) (file []byte, ok bool) {
	var code []byte
	var machine uint16
	switch goarch {
	case "amd64":
		code, machine = calibAMD64, 62 // EM_X86_64
	case "arm64":
		machine = 183 // EM_AARCH64
		for _, ins := range calibARM64 {
			code = binary.LittleEndian.AppendUint32(code, ins)
		}
	default:
		return nil, false
	}
	size := uint64(calibHeaders + len(code))
	var b bytes.Buffer
	put := func(v ...any) {
		for _, x := range v {
			_ = binary.Write(&b, binary.LittleEndian, x)
		}
	}
	b.WriteString("\x7fELF\x02\x01\x01") // 64 bits, little-endian
	b.Write(make([]byte, 9))
	put(uint16(2), machine, uint32(1)) // ET_EXEC
	put(uint64(calibBase+calibHeaders+calibStartOff), uint64(64), uint64(0), uint32(0))
	put(uint16(64), uint16(56), uint16(2), uint16(64), uint16(0), uint16(0)) // no sections
	// PT_LOAD, read and execute
	put(uint32(1), uint32(5), uint64(0), uint64(calibBase), uint64(calibBase), size, size, uint64(0x10000))
	// PT_GNU_STACK, read and write
	put(uint32(0x6474e551), uint32(6), uint64(0), uint64(0), uint64(0), uint64(0), uint64(0), uint64(16))
	b.Write(code)
	return b.Bytes(), true
}
