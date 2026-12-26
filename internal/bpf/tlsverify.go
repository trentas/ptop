//go:build linux && ebpf

package bpf

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/trentas/ptop/pkg/symbol"
)

const goTLSClientSymbol = "crypto/tls.(*Conn).clientHandshake"

// TLSVerifyTracer loads tlsverify.bpf.o beside a TLSMetaTracer, whose ring its
// records go to: whether each TLS client handshake verifies the server's
// certificate, at the library that makes it (#215).
type TLSVerifyTracer struct {
	coll    *ebpf.Collection
	links   []link.Link
	uprobes []*uprobeLinker
	copies  *StackCopies
	gaps    []string

	// OpenSSL and Go say which of the two attached.
	OpenSSL, Go bool
}

// OpenTLSVerifyTracer attaches to the libssl mapped into pid, to the Go program it
// runs, or to both. ErrNoTLSVerify when it has neither.
func OpenTLSVerifyTracer(pid int, meta *TLSMetaTracer) (*TLSVerifyTracer, error) {
	if pid <= 0 {
		return nil, errors.New("invalid pid")
	}
	if meta == nil || meta.coll == nil {
		return nil, errors.New("tlsverify needs the tlsmeta tracer")
	}
	// The maps first: a target whose /proc is refused has to say so, and not that
	// it has no libssl.
	f, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, targetReadError("read the target's mappings", err)
	}
	f.Close()
	exe := fmt.Sprintf("/proc/%d/exe", pid)
	libssl, sslErr := resolveLibSSL(pid)
	noSSL := sslErr != nil
	handshakeAt, configAt, quicAt, goErr := goTLSClientSite(exe)
	if noSSL && errors.Is(goErr, errNoGoTLSClient) {
		return nil, ErrNoTLSVerify
	}

	spec, _, err := loadCollectionSpec(tlsVerifyBPFObj, "tlsverify")
	if err != nil {
		return nil, err
	}
	set := func(name string, v any) {
		if err == nil {
			if err = spec.Variables[name].Set(v); err != nil {
				err = fmt.Errorf("tlsverify: set %s: %w", name, err)
			}
		}
	}
	if !noSSL {
		var l opensslLayout
		if l, sslErr = openSSLLayoutAt(libssl); sslErr == nil {
			set("ssl_verify_at", l.verifyAt)
			set("ssl_server_at", l.serverAt)
			if l.typed {
				set("ssl_typed", uint32(1))
			}
		} else {
			sslErr = fmt.Errorf("%s: %w", libssl, sslErr)
		}
	}
	if goErr == nil && !meta.taskRegs {
		goErr = ErrKernelTooOld // it says what goroutine a system call is made on
	}
	if goErr == nil {
		set("go_config_at", configAt)
		set("go_quic_at", quicAt)
	}
	if err != nil {
		return nil, err
	}
	copies, err := prepareStackCopies(spec, TargetPID(pid), true)
	if err != nil {
		return nil, fmt.Errorf("tlsverify: %w", err)
	}
	repl := map[string]*ebpf.Map{}
	for _, name := range []string{"tm_events", "tm_counters", "tv_threads", "tv_goroutines", "tv_ssls"} {
		m := meta.coll.Maps[name]
		if m == nil || spec.Maps[name] == nil {
			return nil, fmt.Errorf("tlsverify: no %s map to share", name)
		}
		spec.Maps[name].MaxEntries = m.MaxEntries()
		repl[name] = m
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: repl})
	if err != nil {
		return nil, kprobeLoadError("load tlsverify collection", err)
	}
	t := &TLSVerifyTracer{coll: coll}
	tf, err := resolveTarget(TargetPID(pid))
	if err == nil {
		err = writeTargetFilter(coll, coll.Maps["tv_target_pid"], tf)
	}
	if err == nil {
		t.copies, err = openStackCopies(coll, copies)
	}
	if err != nil {
		t.Close()
		return nil, fmt.Errorf("tlsverify: %w", err)
	}

	attach := func(path string, sites ...uprobeSite) error {
		u, links, err := attachUprobeSites(spec, coll, path, pid, sites...)
		if u != nil {
			t.uprobes = append(t.uprobes, u)
		}
		t.links = append(t.links, links...)
		return err
	}
	if sslErr == nil {
		// The entry last: a handshake is then seen from its begin to its end.
		sslErr = attach(libssl,
			uprobeSite{sym: "SSL_free", prog: "uprobe_ssl_free"},
			uprobeSite{sym: "SSL_get_verify_result", prog: "uprobe_ssl_get_verify_result"},
			uprobeSite{sym: "SSL_do_handshake", prog: "uretprobe_ssl_do_handshake", ret: true},
			uprobeSite{sym: "SSL_do_handshake", prog: "uprobe_ssl_do_handshake"})
		t.OpenSSL = sslErr == nil
	}
	if sslErr != nil && !noSSL {
		t.gaps = append(t.gaps, "no handshake of OpenSSL's: "+sslErr.Error())
	}
	if goErr == nil {
		goErr = attach(exe, uprobeSite{sym: goTLSClientSymbol, off: handshakeAt, prog: "uprobe_go_client_handshake"})
		t.Go = goErr == nil
	}
	if goErr != nil && !errors.Is(goErr, errNoGoTLSClient) {
		t.gaps = append(t.gaps, "no handshake of crypto/tls's: "+goErr.Error())
	}
	if !t.OpenSSL && !t.Go {
		t.Close()
		if goErr != nil && !errors.Is(goErr, errNoGoTLSClient) {
			return nil, goErr
		}
		return nil, sslErr
	}
	return t, nil
}

func openSSLLayoutAt(path string) (opensslLayout, error) {
	f, err := os.Open(path)
	if err != nil {
		return opensslLayout{}, err
	}
	defer f.Close()
	l, err := readOpenSSLLayout(f)
	return l, err
}

var errNoGoTLSClient = errors.New("not a Go program, or one that is no TLS client")

// goTLSClientSite is where in the file goTLSClientSymbol is probed (goBodyAt; a
// second hit for one handshake replaces its first), and where the Conn it
// is called on keeps what is read. errNoGoTLSClient when the program is not a Go
// one, or never calls it: the linker leaves it out then.
func goTLSClientSite(path string) (off, configAt, quicAt uint64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, targetReadError("open the target's executable", err)
	}
	defer f.Close()
	mod, err := symbol.OpenModule(f, path)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("parse %s: %w", path, err)
	}
	if !mod.IsGo() {
		return 0, 0, 0, errNoGoTLSClient
	}
	vaddr, _, ok := mod.FuncStart(goTLSClientSymbol)
	if !ok {
		return 0, 0, 0, errNoGoTLSClient
	}
	if off, _, err = goBodyAt(f, mod, goTLSClientSymbol, vaddr, runtime.GOARCH); err != nil {
		return 0, 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	version := ""
	if bi, err := buildinfo.Read(f); err == nil {
		version = bi.GoVersion
	}
	configAt, quicAt, err = goTLSConn(version, runtime.GOARCH)
	return off, configAt, quicAt, err
}

// Copies is the stacks of the handshakes that verify nothing, or by a check of
// the program's own. A record's Copy names its own, which is in the ring before
// the record is.
func (t *TLSVerifyTracer) Copies() *StackCopies {
	if t == nil {
		return nil
	}
	return t.copies
}

// AttachMode is the path the uprobes took (#218).
func (t *TLSVerifyTracer) AttachMode() string {
	if t == nil {
		return ""
	}
	var multi, perf bool
	for _, u := range t.uprobes {
		multi, perf = multi || u.viaMulti, perf || u.viaPerf
	}
	return uprobeAttachMode(multi, perf)
}

// CoverageGaps is what the probe attached without, nil when it has everything the
// target has.
func (t *TLSVerifyTracer) CoverageGaps() []string {
	if t == nil {
		return nil
	}
	return t.gaps
}

func (t *TLSVerifyTracer) Close() error {
	if t == nil {
		return nil
	}
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
	for _, u := range t.uprobes {
		u.close()
	}
	t.uprobes = nil
	t.copies.close()
	if t.coll != nil {
		t.coll.Close()
		t.coll = nil
	}
	return nil
}
