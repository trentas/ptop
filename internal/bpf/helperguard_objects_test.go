//go:build linux && ebpf

package bpf

import (
	"bytes"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// compiledObjects are the objects this build embeds, by file name.
var compiledObjects = map[string][]byte{
	"calib.bpf.o":    calibBPFObj,
	"cpu.bpf.o":      cpuBPFObj,
	"cpuprof.bpf.o":  cpuprofBPFObj,
	"futex.bpf.o":    futexBPFObj,
	"goalloc.bpf.o":  goallocBPFObj,
	"gopause.bpf.o":  gopauseBPFObj,
	"heap.bpf.o":     heapBPFObj,
	"io.bpf.o":       ioBPFObj,
	"jvmpause.bpf.o": jvmpauseBPFObj,
	"memory.bpf.o":   memoryBPFObj,
	"network.bpf.o":  networkBPFObj,
	"proc.bpf.o":     procBPFObj,
	"security.bpf.o": securityBPFObj,
	"signal.bpf.o":   signalBPFObj,
	"node.bpf.o":     nodeBPFObj,
	"nodedns.bpf.o":  nodeDNSBPFObj,

	"nodesyscall.bpf.o": nodeSyscallBPFObj,
	"nodedisk.bpf.o":    nodeDiskBPFObj,
	"nodedrop.bpf.o":    nodeDropBPFObj,
	"noderunq.bpf.o":    nodeRunqBPFObj,
	"nodestall.bpf.o":   nodeStallBPFObj,
	"nodeblock.bpf.o":   nodeBlockBPFObj,
	"nodecred.bpf.o":    nodeCredBPFObj,

	"syscalls.bpf.o":  syscallsBPFObj,
	"threads.bpf.o":   threadsBPFObj,
	"dns.bpf.o":       dnsBPFObj,
	"drops.bpf.o":     dropsBPFObj,
	"dbclient.bpf.o":  dbClientBPFObj,
	"resolver.bpf.o":  resolverBPFObj,
	"startup.bpf.o":   startupBPFObj,
	"tlsmeta.bpf.o":   tlsMetaBPFObj,
	"tlsverify.bpf.o": tlsVerifyBPFObj,
	"offcpu.bpf.o":    offcpuBPFObj,
	"waits.bpf.o":     waitsBPFObj,
	"inotify.bpf.o":   inotifyBPFObj,
	"unlinked.bpf.o":  unlinkedBPFObj,
	"tls.bpf.o":       tlsBPFObj,
}

// userReadPrograms pins the programs that read a process's memory. A new one
// fails here until it is listed: the read is a reviewed decision.
var userReadPrograms = map[string][]string{
	"cpuprof.bpf.o": {"handle_cpu_sample"}, // the top of the stack, unwound in ptop (#221)
	"io.bpf.o":      {"handle_sys_exit"},
	// The top of the stack of a sample of the events, unwound in ptop (#221).
	"futex.bpf.o": {"handle_enter_futex"},
	"heap.bpf.o":  {"uretprobe_calloc", "uretprobe_malloc", "uretprobe_realloc"},
	"dns.bpf.o":   {"handle_dns_enter", "handle_dns_exit"}, // a message's header and question (#237)
	// The same, of any process, behind a lookup of the port (#237).
	"nodedns.bpf.o": {"handle_node_dns_recv", "handle_node_dns_recv6",
		"handle_node_dns_send", "handle_node_dns_send6"},
	"nodecred.bpf.o":  {"handle_node_cred_send"},                                   // a request's method and path, to a metadata address (#225)
	"dbclient.bpf.o":  {"handle_db_send"},                                          // the first bytes of a connection, which leave the kernel in no form (#230)
	"startup.bpf.o":   {"startup_switch", "startup_sys_enter", "startup_sys_exit"}, // a poll's one fd, a send's address, an open's path (#243)
	"tlsmeta.bpf.o":   {"handle_tlsmeta_exit"},                                     // a handshake's records (#215)
	"tlsverify.bpf.o": {"uprobe_go_client_handshake", "uprobe_ssl_do_handshake"},   // a library's setting, and the stack (#215)
	"offcpu.bpf.o":    {"offcpu_classify"},
	"security.bpf.o":  {"handle_sec_sys_enter"},
	// The name asked for and the addresses given (#217).
	"resolver.bpf.o": {"uprobe_go_dial_single", "uretprobe_getaddrinfo"},
	"syscalls.bpf.o": {"handle_sys_exit"}, // a failed path call's path (#242)
	"tls.bpf.o": {"uretprobe_ssl_read", "uretprobe_ssl_read_ex",
		"uretprobe_ssl_write", "uretprobe_ssl_write_ex"}, // the count through its pointer, and the plaintext (#216)
}

func loadCompiled(t *testing.T) map[string]*ebpf.CollectionSpec {
	t.Helper()
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("no objects are built for %s", runtime.GOARCH)
	}
	sources, _ := filepath.Glob("programs/*.bpf.c")
	if len(sources) != len(compiledObjects) {
		t.Fatalf("%d sources, %d objects in compiledObjects: list the new one", len(sources), len(compiledObjects))
	}
	out := map[string]*ebpf.CollectionSpec{}
	for _, s := range sources {
		obj := strings.TrimSuffix(filepath.Base(s), ".c") + ".o"
		b, ok := compiledObjects[obj]
		if !ok || len(b) == 0 {
			t.Fatalf("%s is not embedded", obj)
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", obj, err)
		}
		out[obj] = spec
	}
	return out
}

func TestCompiledObjectsCallOnlyAllowedHelpers(t *testing.T) {
	allow := readAllowlist(t)
	for obj, spec := range loadCompiled(t) {
		for _, v := range HelperViolations(obj, spec, allow) {
			t.Error(v)
		}
	}
}

func TestUserReadsAreFiltered(t *testing.T) {
	for obj, spec := range loadCompiled(t) {
		reads, unfiltered, err := UserReads(spec)
		if err != nil {
			t.Errorf("%s: %v", obj, err)
			continue
		}
		for _, u := range unfiltered {
			t.Errorf("%s: %s calls %s (instruction %d) on a path that never consults the target filter", obj, u.Program, u.Helper, u.Index)
		}
		if got, want := sortedReadPrograms(reads), userReadPrograms[obj]; !reflect.DeepEqual(got, want) && (len(got) > 0 || len(want) > 0) {
			t.Errorf("%s: programs reading user memory %v, pinned %v", obj, got, want)
		}
	}
}

// The answer to a metadata request is the credential (#225): nothing may look at one.
func TestCredentialAnswersAreNotRead(t *testing.T) {
	spec := loadCompiled(t)["nodecred.bpf.o"]
	got := map[string]string{}
	for name, p := range spec.Programs {
		got[name] = p.SectionName
	}
	want := map[string]string{nodeCredSendProgram: "fentry/tcp_sendmsg", nodeCredOpenProgram: "fexit/path_openat"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("nodecred.bpf.o has %v, and is to have %v alone", got, want)
	}
}
