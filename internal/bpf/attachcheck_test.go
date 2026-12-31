package bpf

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// A kernel's BTF, built by hand: the five shapes the checks tell apart are
// each one function or event here.
type fakeKernel struct {
	types []btf.Type
}

var (
	tInt    = &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	tULong  = &btf.Int{Name: "long unsigned int", Size: 8}
	tSizeT  = &btf.Typedef{Name: "size_t", Type: tULong}
	tSock   = &btf.Struct{Name: "sock"}
	tReq    = &btf.Struct{Name: "request_sock"}
	tReason = &btf.Enum{Name: "sk_rst_reason", Size: 4,
		Values: []btf.EnumValue{{Name: "SK_RST_REASON_NOT_SPECIFIED", Value: 0}, {Name: "SK_RST_REASON_TCP_ABORT_ON_CLOSE", Value: 11}, {Name: "SK_RST_REASON_MAX", Value: 25}}}
	tSkBuff = &btf.Struct{Name: "sk_buff"}
	tMsghdr = &btf.Struct{Name: "msghdr"}
	tVoidP  = &btf.Pointer{Target: &btf.Void{}}
)

func ptr(t btf.Type) btf.Type { return &btf.Pointer{Target: t} }

func (k *fakeKernel) fn(name string, params ...btf.FuncParam) *fakeKernel {
	k.types = append(k.types, &btf.Func{Name: name, Linkage: btf.GlobalFunc,
		Type: &btf.FuncProto{Return: tInt, Params: params}})
	return k
}

// event declares btf_trace_<name>, as the kernel does for every tracepoint:
// a pointer to a prototype whose first argument is void *__data.
func (k *fakeKernel) event(name string, params ...btf.FuncParam) *fakeKernel {
	all := append([]btf.FuncParam{{Name: "__data", Type: tVoidP}}, params...)
	k.types = append(k.types, &btf.Typedef{Name: "btf_trace_" + name,
		Type: &btf.Pointer{Target: &btf.FuncProto{Return: &btf.Void{}, Params: all}}})
	return k
}

func (k *fakeKernel) spec(t *testing.T) *btf.Spec {
	t.Helper()
	b, err := btf.NewBuilder(k.types, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := b.Spec()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func point(t *testing.T, program string) attachPoint {
	t.Helper()
	ap, ok := attachPointFor(program)
	if !ok {
		t.Fatalf("no attach point for %s", program)
	}
	return ap
}

// The 7.3 kernel this was written on, as BTF and kallsyms show it.
func kernel73() *fakeKernel {
	sendReset := []btf.FuncParam{{Name: "sk", Type: ptr(&btf.Const{Type: tSock})}, {Name: "skb", Type: ptr(tSkBuff)}}
	synRecv := append(slices.Clone(sendReset), btf.FuncParam{Name: "req", Type: ptr(tReq)})
	return (&fakeKernel{}).
		fn("tcp_sendmsg", btf.FuncParam{Name: "sk", Type: ptr(tSock)},
			btf.FuncParam{Name: "msg", Type: ptr(tMsghdr)}, btf.FuncParam{Name: "size", Type: tSizeT}).
		fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "copied", Type: tInt}).
		fn("tcp_conn_request", btf.FuncParam{Name: "rsk_ops", Type: ptr(tInt)}, btf.FuncParam{Name: "af_ops", Type: ptr(tInt)},
			btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "skb", Type: ptr(tSkBuff)}).
		fn("tcp_v4_syn_recv_sock", synRecv...).fn("tcp_v6_syn_recv_sock", synRecv...).
		fn("tcp_v4_send_reset", sendReset...).fn("tcp_v6_send_reset", sendReset...).
		event("tcp_send_reset", btf.FuncParam{Type: ptr(&btf.Const{Type: tSock})},
			btf.FuncParam{Type: ptr(&btf.Const{Type: tSkBuff})}, btf.FuncParam{Type: &btf.Const{Type: tReason}}).
		event("tcp_retransmit_synack", btf.FuncParam{Type: ptr(&btf.Const{Type: tSock})},
			btf.FuncParam{Type: ptr(&btf.Const{Type: tReq})}).
		event("tcp_retransmit_skb", btf.FuncParam{Type: ptr(&btf.Const{Type: tSock})},
			btf.FuncParam{Type: ptr(&btf.Const{Type: tSkBuff})}, btf.FuncParam{Type: tInt}).
		event("sock_send_length", btf.FuncParam{Type: ptr(tSock)}, btf.FuncParam{Type: tInt}, btf.FuncParam{Type: tInt}).
		event("sock_recv_length", btf.FuncParam{Type: ptr(tSock)}, btf.FuncParam{Type: tInt}, btf.FuncParam{Type: tInt})
}

func syms(plain ...string) map[string]*symState {
	m := map[string]*symState{}
	for _, n := range plain {
		m[n] = &symState{plain: true}
	}
	return m
}

func TestAttachCheckTracepointIsWhole(t *testing.T) {
	v := kernelView{btf: kernel73().spec(t)}
	got := v.check(point(t, "handle_synack_retransmit"))
	if got.Refused != "" || len(got.Gaps) != 0 {
		t.Fatalf("a tracepoint whose prototype matches is whole: %+v", got)
	}
	if got.Point() != "tcp:tcp_retransmit_synack" {
		t.Errorf("point = %q", got.Point())
	}
}

// The reason a reset was sent: 6.10's tcp_send_reset has it, an enum, and the
// program is told so; the event before it is no mismatch (#236).
func TestAttachCheckResetReason(t *testing.T) {
	got := kernelView{btf: kernel73().spec(t)}.check(point(t, "handle_send_reset"))
	if got.Refused != "" || !got.Has["reason"] {
		t.Fatalf("7.3's prototype carries the reason: %+v", got)
	}
	old := (&fakeKernel{}).event("tcp_send_reset",
		btf.FuncParam{Type: ptr(&btf.Const{Type: tSock})}, btf.FuncParam{Type: ptr(&btf.Const{Type: tSkBuff})})
	got = kernelView{btf: old.spec(t)}.check(point(t, "handle_send_reset"))
	if got.Refused != "" || got.Has["reason"] {
		t.Fatalf("a prototype without the reason is the event before 6.10, not a mismatch: %+v", got)
	}
	names := resetReasonNames(kernel73().spec(t))
	if names[11] != "tcp_abort_on_close" || names[0] != "not_specified" || len(names) != 2 {
		t.Fatalf("reasons named from the kernel's enum, without MAX: %v", names)
	}
}

// The optional argument: 7.3's tcp_retransmit_skb has err, and the program is
// told so; an older prototype without it is no mismatch.
func TestAttachCheckOptionalArgument(t *testing.T) {
	got := kernelView{btf: kernel73().spec(t)}.check(point(t, "handle_tcp_retransmit"))
	if got.Refused != "" || !got.Has["err"] {
		t.Fatalf("7.3's prototype carries err: %+v", got)
	}
	old := (&fakeKernel{}).event("tcp_retransmit_skb",
		btf.FuncParam{Type: ptr(&btf.Const{Type: tSock})}, btf.FuncParam{Type: ptr(&btf.Const{Type: tSkBuff})})
	got = kernelView{btf: old.spec(t)}.check(point(t, "handle_tcp_retransmit"))
	if got.Refused != "" || got.Has["err"] {
		t.Fatalf("a prototype without err is the older event, not a mismatch: %+v", got)
	}
}

func TestAttachCheckRefusesWhatWouldReadTheWrongArgument(t *testing.T) {
	cases := []struct {
		name, program string
		k             *fakeKernel
		want          string
	}{
		{"no such event", "handle_send_reset", &fakeKernel{}, "no such event"},
		{"event's first argument is not a socket", "handle_send_reset",
			(&fakeKernel{}).event("tcp_send_reset", btf.FuncParam{Type: ptr(tSkBuff)}),
			"argument 1 (unnamed) is struct sk_buff *, and the program reads it as struct sock *"},
		{"the request is not a request", "handle_synack_retransmit",
			(&fakeKernel{}).event("tcp_retransmit_synack", btf.FuncParam{Type: ptr(tSock)}, btf.FuncParam{Type: ptr(tSock)}),
			"argument 2 (unnamed) is struct sock *, and the program reads it as struct request_sock *"},
		{"no prototype", "handle_tcp_sendmsg", &fakeKernel{}, "no prototype in the kernel's BTF"},
		// A signature change: the size moved, and the program would read a
		// pointer as a byte count.
		{"argument moved", "handle_tcp_sendmsg",
			(&fakeKernel{}).fn("tcp_sendmsg", btf.FuncParam{Name: "sk", Type: ptr(tSock)},
				btf.FuncParam{Name: "size", Type: tSizeT}, btf.FuncParam{Name: "msg", Type: ptr(tMsghdr)}),
			"argument 3 (msg) is struct msghdr *, and the program reads it as an integer"},
		{"argument gone", "handle_tcp_cleanup_rbuf",
			(&fakeKernel{}).fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}),
			"its prototype has 1 argument(s), and the program reads copied as argument 2"},
		{"two functions of the name, two prototypes", "handle_tcp_cleanup_rbuf",
			(&fakeKernel{}).
				fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "copied", Type: tInt}).
				fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "m", Type: ptr(tMsghdr)}),
			"2 functions of that name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := kernelView{btf: c.k.spec(t), syms: syms("tcp_sendmsg", "tcp_cleanup_rbuf")}.check(point(t, c.program))
			if !strings.Contains(got.Refused, c.want) {
				t.Fatalf("refused = %q, want it to say %q", got.Refused, c.want)
			}
			if got.Partial() {
				t.Error("a refused point is not partial: it does not attach")
			}
		})
	}
}

// One function compiled into several units is one function.
func TestAttachCheckDuplicatePrototypesThatAgree(t *testing.T) {
	k := (&fakeKernel{}).
		fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "copied", Type: tInt}).
		fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "copied", Type: tInt})
	got := kernelView{btf: k.spec(t), syms: syms("tcp_cleanup_rbuf")}.check(point(t, "handle_tcp_cleanup_rbuf"))
	if got.Refused != "" {
		t.Fatalf("identical prototypes are one function: %s", got.Refused)
	}
}

// Every kprobe is partial: an inlined call site leaves no trace a host keeps.
func TestAttachCheckKprobeIsPartialForInlining(t *testing.T) {
	got := kernelView{btf: kernel73().spec(t), syms: syms("tcp_sendmsg")}.check(point(t, "handle_tcp_sendmsg"))
	if got.Refused != "" || !got.Partial() {
		t.Fatalf("an attachable kprobe is partial: %+v", got)
	}
	if len(got.Gaps) != 1 || got.Gaps[0] != inliningGap {
		t.Errorf("gaps = %q, want only the inlining one", got.Gaps)
	}
}

// The functions node mode's DNS lane reads at (#237): a hook on a function's
// entry or its return misses what a kprobe there would, and one that moved is
// refused.
func TestAttachCheckFentry(t *testing.T) {
	params := []btf.FuncParam{{Name: "sk", Type: ptr(tSock)}, {Name: "msg", Type: ptr(tMsghdr)}, {Name: "len", Type: tSizeT}}
	view := func(ps []btf.FuncParam, symbols ...string) kernelView {
		return kernelView{btf: (&fakeKernel{}).fn("udp_sendmsg", ps...).spec(t), syms: syms(symbols...)}
	}
	got := view(params, "udp_sendmsg").check(point(t, "handle_node_dns_send"))
	if got.Refused != "" || !slices.Equal(got.Gaps, []string{inliningGap}) {
		t.Errorf("it attaches, and call sites may be inlined: %+v", got)
	}
	if got.Kind != AttachKindFentry || got.Point() != "udp_sendmsg" {
		t.Errorf("%s %s, want fentry udp_sendmsg", got.Kind, got.Point())
	}
	if got := view(params).check(point(t, "handle_node_dns_send")); got.Refused == "" {
		t.Errorf("a function that is not in the kernel: %+v", got)
	}
	// Before 4.1 an iocb came first. Any such move has to be refused.
	moved := append([]btf.FuncParam{{Name: "iocb", Type: ptr(tInt)}}, params...)
	if got := view(moved, "udp_sendmsg").check(point(t, "handle_node_dns_send")); got.Refused == "" {
		t.Errorf("an argument in another place: %+v", got)
	}
}

func TestAttachCheckClonesAreNamed(t *testing.T) {
	s := syms("tcp_cleanup_rbuf")
	s["tcp_cleanup_rbuf"].clones = []string{"tcp_cleanup_rbuf.constprop.0", "tcp_cleanup_rbuf.isra.0"}
	got := kernelView{btf: kernel73().spec(t), syms: s}.check(point(t, "handle_tcp_cleanup_rbuf"))
	if !got.Partial() || len(got.Clones) != 2 {
		t.Fatalf("clones make it partial, named: %+v", got)
	}
	if !strings.Contains(got.Gaps[0], "tcp_cleanup_rbuf.constprop.0, tcp_cleanup_rbuf.isra.0") {
		t.Errorf("the gap names the clones: %q", got.Gaps[0])
	}
}

// In BTF and not in kallsyms: inlined everywhere. The attach would fail with
// ENOENT; the verdict says why.
func TestAttachCheckFullyInlined(t *testing.T) {
	s := map[string]*symState{"tcp_cleanup_rbuf": {clones: []string{"tcp_cleanup_rbuf.part.0"}}}
	got := kernelView{btf: kernel73().spec(t), syms: s}.check(point(t, "handle_tcp_cleanup_rbuf"))
	if !strings.Contains(got.Refused, "inlined at every call site") || !strings.Contains(got.Refused, "tcp_cleanup_rbuf.part.0") {
		t.Fatalf("refused = %q", got.Refused)
	}
}

func TestAttachCheckUnreadableKallsyms(t *testing.T) {
	got := kernelView{btf: kernel73().spec(t), symsErr: errors.New("permission denied")}.check(point(t, "handle_tcp_sendmsg"))
	if got.Refused != "" || len(got.Gaps) != 2 || !strings.Contains(got.Gaps[0], "permission denied") {
		t.Fatalf("an unreadable kallsyms is a gap, not a refusal: %+v", got)
	}
}

func TestReadKallsyms(t *testing.T) {
	const listing = `0000000000000000 T tcp_sendmsg
0000000000000000 t tcp_cleanup_rbuf.isra.0
0000000000000000 t tcp_cleanup_rbuf.constprop.0.isra.0
0000000000000000 t tcp_cleanup_rbuf.part.0.cold
0000000000000000 t tcp_cleanup_rbuf.cold
0000000000000000 T tcp_cleanup_rbuf
0000000000000000 d tcp_sendmsg.isra.0
0000000000000000 t tcp_sendmsg.part.1	[some_module]
0000000000000000 t tcp_sendmsg_locked
0000000000000000 t tcp_reset.isra.3
0000000000000000 t early_drop	[nf_conntrack]
0000000000000000 t alloc_fd	[some_module]
`
	got, err := readKallsyms(strings.NewReader(listing), map[string]bool{
		"tcp_sendmsg": true, "tcp_cleanup_rbuf": true, "tcp_reset": true, "tcp_retransmit_skb": true,
		"early_drop": true, "alloc_fd": true})
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, plain bool, clones ...string) {
		t.Helper()
		st := got[name]
		if st == nil {
			st = &symState{}
		}
		if st.plain != plain || strings.Join(st.clones, ",") != strings.Join(clones, ",") {
			t.Errorf("%s: plain %v clones %v, want plain %v clones %v", name, st.plain, st.clones, plain, clones)
		}
	}
	// A .cold part is no entry point; a data symbol and a module's are not
	// the kernel's text; tcp_sendmsg_locked is another function.
	check("tcp_sendmsg", true)
	check("tcp_cleanup_rbuf", true, "tcp_cleanup_rbuf.constprop.0.isra.0", "tcp_cleanup_rbuf.isra.0")
	check("tcp_reset", false, "tcp_reset.isra.3")
	check("tcp_retransmit_skb", false)
	// But for a point that is in a module, of that module.
	check("early_drop", true)
	check("alloc_fd", false)
}

// A point in a module waits for it, and is then checked as any other.
func TestAttachCheckOfAModule(t *testing.T) {
	ap := point(t, "handle_node_conntrack_full")
	v := kernelView{btf: kernel73().spec(t), syms: syms("early_drop")}
	if got := v.check(ap); got.Refused != "nf_conntrack is not loaded" || got.Refused != ap.Module+notLoaded {
		t.Errorf("with no module: %q", got.Refused)
	}
	v.module = func(string) (*btf.Spec, error) { return nil, os.ErrPermission }
	if got := v.check(ap); !strings.Contains(got.Refused, "could not be read from the BTF of nf_conntrack") {
		t.Errorf("a module that cannot be read: %q", got.Refused)
	}
	net := btf.FuncParam{Name: "net", Type: ptr(&btf.Struct{Name: "net", Size: 8})}
	for _, c := range []struct {
		what   string
		first  btf.FuncParam
		refuse bool
	}{
		{"its prototype", net, false},
		{"another", btf.FuncParam{Name: "hash", Type: tInt}, true},
	} {
		v.module = func(name string) (*btf.Spec, error) {
			return (&fakeKernel{}).fn("early_drop", c.first, btf.FuncParam{Name: "hash", Type: tInt}).spec(t), nil
		}
		if got := v.check(ap); (got.Refused != "") != c.refuse {
			t.Errorf("%s: %q", c.what, got.Refused)
		}
	}
	// Built in, it is in the kernel's own.
	if got := (kernelView{btf: (&fakeKernel{}).fn("early_drop", net).spec(t), syms: syms("early_drop")}).check(ap); got.Refused != "" {
		t.Errorf("built in: %q", got.Refused)
	}
}

func TestAttachOutlookCoverage(t *testing.T) {
	v := kernelView{btf: kernel73().spec(t), syms: syms("tcp_sendmsg", "tcp_cleanup_rbuf", "tcp_conn_request",
		"tcp_v4_syn_recv_sock", "tcp_v6_syn_recv_sock", "tcp_v4_send_reset", "tcp_v6_send_reset")}
	var all []AttachVerdict
	for _, ap := range attachPoints {
		all = append(all, v.check(ap))
	}

	// 6.4+: the byte lane is the tracepoints and the error events attach whole.
	// What never reached accept is seen at kprobes, partial as any (#236).
	const inbound = 5
	a := &AttachOutlook{Verdicts: all}
	if blocker, gaps := a.coverage("network"); blocker != "" || len(gaps) != inbound || !strings.HasPrefix(gaps[0], "tcp_conn_request: ") {
		t.Fatalf("network on tracepoints is partial for its inbound kprobes alone: %q %q", blocker, gaps)
	}
	// Before 6.4: the byte lane's kprobes are used too.
	a.NetKprobeLane = true
	if _, gaps := a.coverage("network"); len(gaps) != inbound+2 || !strings.HasPrefix(gaps[inbound], "tcp_sendmsg: ") {
		t.Fatalf("the kprobe lane is partial, per kprobe: %q", gaps)
	}

	// A refused error event is a gap; a refused byte-lane kprobe stops it.
	old := (&fakeKernel{}).
		fn("tcp_sendmsg", btf.FuncParam{Name: "sk", Type: ptr(tSock)}).
		fn("tcp_cleanup_rbuf", btf.FuncParam{Name: "sk", Type: ptr(tSock)}, btf.FuncParam{Name: "copied", Type: tInt})
	v = kernelView{btf: old.spec(t), syms: syms("tcp_sendmsg", "tcp_cleanup_rbuf")}
	all = nil
	for _, ap := range attachPoints {
		all = append(all, v.check(ap))
	}
	a = &AttachOutlook{Verdicts: all, NetKprobeLane: true}
	blocker, _ := a.coverage("network")
	if !strings.HasPrefix(blocker, "kprobe tcp_sendmsg refused: ") {
		t.Fatalf("a required point refused blocks the collector: %q", blocker)
	}
	a.NetKprobeLane = false
	_, gaps := a.coverage("network")
	if len(gaps) != 3+inbound || !strings.Contains(gaps[0], "tcp:tcp_retransmit_skb not attached: this kernel has no such event") {
		t.Fatalf("a missing error event is a gap: %q", gaps)
	}
}

// Every kprobe and tp_btf program has its row, so none attaches unchecked.
func TestAttachPointsMatchPrograms(t *testing.T) {
	files, err := filepath.Glob("programs/*.bpf.c")
	if err != nil || len(files) == 0 {
		t.Fatalf("no BPF programs found: %v", err)
	}
	re := regexp.MustCompile(`SEC\("(kprobe|kretprobe|tp_btf|fentry|fexit)/([A-Za-z0-9_]+)"\)\s*\n\s*int\s+(?:BPF_KPROBE\(|BPF_KRETPROBE\(|BPF_PROG\()?([A-Za-z0-9_]+)`)
	seen := map[string]bool{}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			kind, name, prog := m[1], m[2], m[3]
			seen[prog] = true
			ap, ok := attachPointFor(prog)
			switch {
			case !ok:
				t.Errorf("%s: SEC(%q) program %s has no row in attachPoints", filepath.Base(f), kind+"/"+name, prog)
			case string(ap.Kind) != kind || ap.Name != name:
				t.Errorf("%s: %s hooks %s/%s, its row says %s/%s", filepath.Base(f), prog, kind, name, ap.Kind, ap.Name)
			case ap.Collector != programToCollector[filepath.Base(f)]:
				t.Errorf("%s: row for %s names collector %s", filepath.Base(f), prog, ap.Collector)
			}
		}
	}
	for _, ap := range attachPoints {
		if !seen[ap.Program] {
			t.Errorf("attachPoints lists %s, which no program hooks", ap.Program)
		}
	}
}
