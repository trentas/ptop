package bpf

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

func enumSpec(t *testing.T, enums ...*btf.Enum) *btf.Spec {
	t.Helper()
	var types []btf.Type
	for _, e := range enums {
		types = append(types, e)
	}
	b, err := btf.NewBuilder(types, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// The names are the kernel's own, and a number it does not name survives as one.
func TestDropReasonsAreTheKernelsOwn(t *testing.T) {
	kernel := enumSpec(t,
		&btf.Enum{Name: "skb_drop_reason", Size: 4, Values: []btf.EnumValue{
			{Name: "SKB_NOT_DROPPED_YET", Value: 0}, {Name: "SKB_DROP_REASON_NOT_SPECIFIED", Value: 2}, {Name: "SKB_DROP_REASON_NO_SOCKET", Value: 3},
			{Name: "SKB_DROP_REASON_MAX", Value: 4}, {Name: "SKB_DROP_REASON_SUBSYS_MASK", Value: 0xffff0000}}},
		&btf.Enum{Name: "qdisc_drop_reason", Size: 4, Values: []btf.EnumValue{{Name: "__QDISC_DROP_REASON", Value: 3 << 16}, {Name: "QDISC_DROP_OVERLIMIT", Value: 3<<16 | 2}}})
	asked := 0
	d := readDropReasons(kernel, func(module string) (*btf.Spec, error) {
		if asked++; module != "openvswitch" {
			return nil, errors.New("not loaded")
		}
		return enumSpec(t, &btf.Enum{Name: "ovs_drop_reason", Size: 4, Values: []btf.EnumValue{{Name: "OVS_DROP_EXPLICIT", Value: 2<<16 | 3}}}), nil
	})
	for n, want := range map[uint32]string{
		2: "not_specified", 3: "no_socket", 4: "4", 200: "200", 3<<16 | 2: "qdisc_drop_overlimit", 3 << 16: "0x30000",
		2<<16 | 3: "ovs_drop_explicit", 1<<16 | 7: "0x10007", 0xffff0000: "0xffff0000",
	} {
		if got := d.name(n); got != want {
			t.Errorf("%#x: %s, want %s", n, got, want)
		}
	}
	for name, want := range map[string]bool{"no_socket": true, "ovs_drop_explicit": true, "200": true, "3": false, "0x10007": true, "netfilter_dorp": false, "": false} {
		if got := d.has(name); got != want {
			t.Errorf("has %q: %v", name, got)
		}
	}
	was := asked
	if d.name(1<<16 | 8); asked != was {
		t.Error("a module that is not there is looked for at every reason")
	}
	if got := d.number("not_specified"); got != 2 {
		t.Errorf("not_specified is %d", got)
	}
	if got := d.number("queue_purge"); got != ^uint32(0) {
		t.Errorf("a reason the kernel does not have is %d", got)
	}
}

func TestKernelText(t *testing.T) {
	const table = "0000000000000000 A fixed_percpu_data\n" +
		"ffffffff81000000 T _stext\nffffffff81000100 T first\nffffffff81000200 t second.constprop.0\nffffffff81000280 d a_table\nffffffff81000300 T third\n" +
		"ffffffffc0000000 t nft_do_chain\t[nf_tables]\n"
	reads := 0
	open := func(s string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { reads++; return io.NopCloser(strings.NewReader(s)), nil }
	}
	text := &kernelText{open: open(table), names: map[uint64]string{}}
	at := map[uint64]string{0xffffffff81000150: "first", 0xffffffff81000200: "first", 0xffffffff810002f0: "second", 0xffffffffc0000040: "nft_do_chain", 0x10: ""}
	var ask []uint64
	for a := range at {
		ask = append(ask, a)
	}
	text.learn(ask)
	text.learn(ask)
	for a, want := range at {
		if got := text.name(a); got != want {
			t.Errorf("%#x is in %q, want %q", a, got, want)
		}
	}
	if reads != 1 {
		t.Errorf("the table was read %d times", reads)
	}
	if text.hidden() {
		t.Error("a table with addresses reads as hidden")
	}
	text.open = open("0000000000000000 T _stext\n0000000000000000 T first\n")
	if !text.hidden() {
		t.Error("a table of zeros does not read as hidden")
	}
}
