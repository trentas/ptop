// A program that calls bpf_probe_write_user, for the helper guard's own test
// (#211): the guard must refuse it, or a scan that finds nothing would pass by
// vacuity. It declares the helper itself, so it needs no header, and it reads
// no pt_regs, so the bytecode is the same on every architecture.
//
// Built once and committed beside this file:
//   clang -O2 -target bpf -c forbidden.bpf.c -o forbidden.bpf.o

typedef unsigned int __u32;

static long (*bpf_probe_write_user)(void *dst, const void *src, __u32 len) = (void *)36;

char LICENSE[] __attribute__((section("license"), used)) = "GPL";

__attribute__((section("kprobe/do_nanosleep"), used))
int write_user(void *ctx)
{
	char b[8] = {0};
	bpf_probe_write_user((void *)0x1000, b, sizeof b);
	return 0;
}
