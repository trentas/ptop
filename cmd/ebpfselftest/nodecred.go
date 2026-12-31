//go:build linux && ebpf

package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/trentas/ptop/internal/bpf"
	"github.com/trentas/ptop/internal/node"
	pb "github.com/trentas/ptop/pkg/streampb"
)

//go:embed testdata/nodecred.c
var nodeCredSource []byte

// ─── nodecred: who fetched a cloud identity's credentials (#225) ────────────
//
// A pod with a network of its own, where the metadata addresses are its own too, asks a server
// there in each shape a library lays a request out in. Its volumes are laid out as kubelet's.
// A second pod is on the machine's network. A secret is in the first header of every request,
// in a body, and in a path: it may be nowhere in what ptop tells, or in what the programs keep.

func checkNodeCred(g *grader, _ int) {
	const axis = "nodecred"
	broken := func(what string, err error) { g.broken(axis, what, err) }
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		g.skip(axis, "which pod fetched it", "no cgroup v2 hierarchy at /sys/fs/cgroup")
		return
	}
	dir, err := os.MkdirTemp("", "ptop-selftest-nodecred-")
	if err != nil {
		broken("a scratch directory", err)
		return
	}
	defer os.RemoveAll(dir)
	bin, err := buildC(dir, "nodecred", nodeCredSource, []string{"-O1"})
	if err != nil {
		broken("build nodecred.c", err)
		return
	}
	file := func(path string) error {
		path = filepath.Join(dir, path)
		return firstErr(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte("not a credential\n"), 0o600))
	}
	if err := firstErr(os.MkdirAll(filepath.Join(dir, "volume"), 0o755), atomicWrite(filepath.Join(dir, "volume"), "..2026_12_31_10_00_00.123456789", []string{"token", "namespace"}, "", nil),
		os.MkdirAll(filepath.Join(dir, "run/secrets/kubernetes.io/serviceaccount"), 0o755),
		file("keys-of-a-secret"), file("home/.aws/credentials"), file("home/.oci/config"),
		file("run/secrets/eks.amazonaws.com/serviceaccount/token"),
		// Of nobody's list.
		file("home/.docker/config.json"), file("run/secrets/vault/serviceaccount/token"), file("home/credentials"), file("token")); err != nil {
		broken("the files", err)
		return
	}

	base := fmt.Sprintf("/sys/fs/cgroup/ptop-selftest-nodecred-%d", os.Getpid())
	defer removeCgroups(base)
	pod := func(n int) nodePod {
		return nodePod{base: base, uid: fmt.Sprintf("%08x-0225-4b12-8c4e-%012d", os.Getpid(), n), cid: strings.Repeat(fmt.Sprintf("0225%04d", n), 8)}
	}
	secret := strings.Repeat("S3cr3t", 20)
	start := func(p nodePod, more ...string) (*runningPod, error) {
		if err := p.mkdir(); err != nil {
			return nil, err
		}
		cg, err := os.Open(p.dir())
		if err != nil {
			return nil, err
		}
		defer cg.Close()
		cmd := exec.Command(bin, append([]string{dir, secret}, more...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd()), Pdeathsig: syscall.SIGKILL}
		if len(more) > 0 {
			cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWNET | syscall.CLONE_NEWNS
		}
		in, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		r := &runningPod{cmd: cmd, in: in, out: bufio.NewReader(out)}
		if _, err := r.line(); err != nil {
			r.stop()
			return nil, err
		}
		return r, nil
	}
	pods := []nodePod{pod(1), pod(2), pod(3)}
	var running []*runningPod
	for i, p := range pods {
		defer p.rmdir()
		more := []string{"net"}
		if i == 2 { // on the machine's network
			more = nil
		}
		r, err := start(p, more...)
		if err != nil {
			broken("a pod", err)
			return
		}
		defer r.stop()
		running = append(running, r)
	}

	rec, err := node.Start(node.Options{Budget: noBudget, Watch: bpf.NodeOptions{Credentials: true}})
	if err != nil {
		broken("start the recorder", err)
		return
	}
	defer func() { _ = rec.Close() }()
	// What the programs keep is looked at by itself: the recorder drops the paths.
	raw, untold, err := bpf.OpenNodeCredTracer()
	if err != nil {
		if strings.Contains(err.Error(), "trampolines") {
			g.skip(axis, "who fetched what", err.Error())
			return
		}
		broken("load the programs", err)
		return
	}
	defer raw.Close()
	if untold != (bpf.NodeCredUntold{}) {
		broken("load both of the programs", fmt.Errorf("%+v", untold))
		return
	}
	do := func(r *runningPod, format string, a ...any) {
		if err != nil {
			return
		}
		if _, err = io.WriteString(r.in, fmt.Sprintf(format, a...)+"\n"); err == nil {
			_, err = r.line()
		}
	}
	const (
		imds  = "169.254.169.254"
		roles = "/latest/meta-data/iam/security-credentials/"
	)
	one, two, host := running[0], running[1], running[2]
	do(one, "ask 4 %s 80 1 one PUT /latest/api/token", imds)
	do(one, "ask 4 %s 80 1 one GET %s", imds, roles)
	do(one, "ask 4 %s 80 3 one GET %snode-role?q=%s", imds, roles, secret)
	do(one, "ask m ::ffff:%s 80 4 vec GET %snode-role", imds, roles)
	do(one, "ask 4 %s 80 5 apart GET %snode-role", imds, roles)
	do(one, "ask 6 fd00:ec2::254 80 6 one GET %snode-role", roles)
	do(one, "ask 4 169.254.170.23 80 7 one GET /v1/credentials")
	do(one, "ask 4 %s 80 8 one GET /computeMetadata/v1/instance/service-accounts/default/token", imds)
	do(one, "ask 4 %s 80 9 one POST /metadata/identity/oauth2/token", imds)
	// Not told, or not whole.
	do(one, "ask 4 %s 80 2 one GET %s%s", imds, roles, secret)
	do(one, "ask 4 %s 80 1 one GET /%s", imds, secret)
	do(one, "ask 4 %s 80 2 cut GET %snode-role", imds, roles)
	do(one, "ask 4 %s 80 1 one GET %s%s", imds, roles, strings.Repeat(secret, 3))
	do(one, "ask 4 %s 80 1 split GET %snode-role", imds, roles)
	// Of nobody's list.
	do(one, "ask 4 169.254.169.253 80 5 one GET %selsewhere", roles)
	do(one, "ask 4 %s 8080 5 one GET %selsewhere", imds, roles)
	do(two, "ask 4 %s 80 2000 one GET %snode-role", imds, roles)

	at := func(p string) string { return filepath.Join(dir, p) }
	const token = "run/secrets/kubernetes.io/serviceaccount"
	do(one, "open r 3 %s", at(token+"/token"))
	do(one, "opencd 4 %s token", at(token))
	do(one, "open w 5 %s", at(token+"/token"))
	do(one, "open r 5 %s", at(token+"/namespace"))
	do(one, "open r 2 %s", at("home/.aws/credentials")) // which is another file, mounted on it
	do(one, "open r 5 %s", at("home/.aws/none"))
	for _, p := range []string{"home/.docker/config.json", "run/secrets/vault/serviceaccount/token", "home/credentials", "token"} {
		do(one, "open r 5 %s", at(p))
	}
	do(host, "open r 6 %s", at("run/secrets/eks.amazonaws.com/serviceaccount/token"))
	do(host, "open r 7 %s", at("home/.oci/config"))
	if err != nil {
		broken("what the pods do", err)
		return
	}
	kept, err := raw.Next()
	if err != nil {
		broken("what the programs kept", err)
		return
	}

	res := rec.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{Top: 1000})
	of := func(p nodePod) (rows []string) {
		for _, a := range res.Accesses {
			if a.Owner.PodUid != p.uid {
				continue
			}
			short := func(s, prefix string) string { return strings.TrimPrefix(s, prefix) }
			row := fmt.Sprintf("%d %s %s", a.Count, a.Place, a.Comm)
			if a.Path != 0 {
				row += " " + short(a.Path.String(), "NODE_CREDENTIAL_PATH_")
			}
			if a.IdentityName != "" {
				row += " " + a.IdentityName
			}
			if a.Token != 0 {
				row += " token " + short(a.Token.String(), "NODE_CREDENTIAL_TOKEN_")
			}
			switch {
			case a.HostNetwork == nil:
				row += " network?"
			case *a.HostNetwork:
				row += " host"
			}
			rows = append(rows, row)
		}
		return rows
	}
	is := func(what string, p nodePod, want ...string) {
		got := of(p)
		g.check(axis, what, sameRows(strings.Join(got, ", "), strings.Join(want, ", ")), strings.Join(want, ", "), strings.Join(got, ", "))
	}
	is("a pod's requests and files: each place, by what it was for, whose, and how often", pods[0],
		"1 "+imds+" fetcher SESSION_TOKEN",
		"1 "+imds+" fetcher ROLE_LIST token REQUESTED",
		"12 "+imds+" fetcher ROLE_CREDENTIALS node-role token REQUESTED",
		"6 fd00:ec2::254 fetcher ROLE_CREDENTIALS node-role token REQUESTED",
		"7 169.254.170.23 fetcher ROLE_CREDENTIALS",
		"8 "+imds+" fetcher SA_TOKEN default",
		"9 "+imds+" fetcher SA_TOKEN",
		"3 "+imds+" fetcher OTHER",
		"4 "+imds+" fetcher UNREAD",
		"7 /secrets/kubernetes.io/serviceaccount/token fetcher",
		"2 /.aws/credentials fetcher")
	is("one that asked for no session's token, 2000 times over one connection", pods[1],
		"2000 "+imds+" fetcher ROLE_CREDENTIALS node-role token UNKNOWN")
	is("one on the machine's network", pods[2],
		"6 /secrets/eks.amazonaws.com/serviceaccount/token fetcher host", "7 /.oci/config fetcher host")

	told, err := protojson.Marshal(res)
	if err != nil {
		broken("the answer", err)
		return
	}
	g.check(axis, "  the secret in a header, a query, a body and a path is nowhere in it", !strings.Contains(string(told), secret[:12]) && len(res.Accesses) > 0, "0 times", fmt.Sprintf("%d times", strings.Count(string(told), secret[:12])))
	var paths []string
	inHeader := 0
	for _, r := range kept.Requests {
		paths = append(paths, r.Path)
		if strings.ContainsAny(r.Path, "? \r\n") || strings.Contains(r.Path, "metadata-token:") {
			inHeader++
		}
	}
	g.check(axis, "  the programs kept paths alone: no query, no header, and none that was cut", inHeader == 0 && len(paths) > 0, "0 of them", fmt.Sprintf("%d of %d", inHeader, len(paths)))
	elsewhere := strings.Count(strings.Join(paths, " "), "elsewhere")
	g.check(axis, "  a request to another address, or another port, is not read", elsewhere == 0, "0 of them", fmt.Sprint(elsewhere))
	g.check(axis, "  nothing was lost", res.LostRequests == 0 && res.LostOpens == 0, "0, 0", fmt.Sprintf("%d, %d", res.LostRequests, res.LostOpens))
}
