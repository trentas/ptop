//go:build linux

// dnshook attaches one of the places node mode could see DNS from (#237), says
// "ready", and at end of input prints what it saw. See run.sh.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: dnshook <hook.o> <arm>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "dnshook:", err)
		os.Exit(1)
	}
}

var arms = map[string][]string{
	"cgroup_skb":   {"skb_out", "skb_in"},
	"kprobe":       {"k_send", "k_recv", "k_got"},
	"fentry":       {"f_send", "f_got"},
	"raw_syscalls": {"s_in", "s_out"},
}

func attach(name string, p *ebpf.Program) (link.Link, error) {
	switch name {
	case "skb_out":
		return link.AttachCgroup(link.CgroupOptions{Path: "/sys/fs/cgroup", Attach: ebpf.AttachCGroupInetEgress, Program: p})
	case "skb_in":
		return link.AttachCgroup(link.CgroupOptions{Path: "/sys/fs/cgroup", Attach: ebpf.AttachCGroupInetIngress, Program: p})
	case "k_send":
		return link.Kprobe("udp_sendmsg", p, nil)
	case "k_recv":
		return link.Kprobe("udp_recvmsg", p, nil)
	case "k_got":
		return link.Kretprobe("udp_recvmsg", p, nil)
	case "s_in":
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_enter", Program: p})
	case "s_out":
		return link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_exit", Program: p})
	}
	return link.AttachTracing(link.TracingOptions{Program: p})
}

func run(obj, arm string) error {
	spec, err := ebpf.LoadCollectionSpec(obj)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, p := range arms[arm] {
		want[p] = true
	}
	for name := range spec.Programs {
		if !want[name] {
			delete(spec.Programs, name)
		}
	}
	fn, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	var recv *btf.Func
	if err := fn.TypeByName("udp_recvmsg", &recv); err != nil {
		return err
	}
	if err := spec.Variables["recv_args"].Set(uint32(len(recv.Type.(*btf.FuncProto).Params))); err != nil {
		return err
	}
	c, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	defer c.Close()
	for _, name := range arms[arm] {
		l, err := attach(name, c.Programs[name])
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		defer l.Close()
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	for i, dir := range []string{"sent", "received"} {
		var per []uint64
		if err := c.Maps["seen"].Lookup(uint32(i), &per); err != nil {
			return err
		}
		var n uint64
		for _, v := range per {
			n += v
		}
		fmt.Printf("%s=%d ", dir, n)
	}
	fmt.Println()
	return nil
}
