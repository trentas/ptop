package node

import (
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

func TestCredentialPaths(t *testing.T) {
	const meta, agent, get, put = bpf.NodeCredMetadata, bpf.NodeCredContainer, bpf.NodeCredGet, bpf.NodeCredPut
	long := strings.Repeat("aB3", 40)
	for _, c := range []struct {
		source   bpf.NodeCredSource
		method   bpf.NodeCredMethod
		path     string
		want     pb.NodeCredentialPath
		identity string
	}{
		{meta, put, "/latest/api/token", credSession, ""},
		{meta, get, "/latest/api/token", credOtherPath, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials/", credRoleList, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials", credRoleList, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials/node-role", credRole, "node-role"},
		{meta, get, "//latest//meta-data/iam/security-credentials/node-role/", credRole, "node-role"},
		{meta, get, "/2021-01-03/meta-data/iam/security-credentials/a+b=c,d.e@f_g", credRole, "a+b=c,d.e@f_g"},
		{meta, get, "/1.0/meta-data/iam/security-credentials/node%2Drole", credRole, "node-role"},
		{meta, get, "/latest/meta-data/ram/security-credentials/ecs-role", credRole, "ecs-role"},
		{meta, get, "/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance", credRole, "ec2-instance"},
		{meta, get, "/latest/dynamic/instance-identity/document", credIdentity, ""},
		{meta, get, "/latest/meta-data/instance-id", credOtherPath, ""},
		{meta, get, "/latest/user-data", credOtherPath, ""},
		// Not a role's name, so none is told.
		{meta, get, "/latest/meta-data/iam/security-credentials/" + long, credOtherPath, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials/a%0Ab", credOtherPath, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials/a%zz", credOtherPath, ""},
		{meta, get, "/latest/meta-data/iam/security-credentials/role/" + long, credOtherPath, ""},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/default/token", credSAToken, "default"},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/", credRoleList, ""},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/app@proj-1.iam.gserviceaccount.com/token", credSAToken, "app@proj-1.iam.gserviceaccount.com"},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/12-compute%40developer.gserviceaccount.com/identity", credIdentity, "12-compute@developer.gserviceaccount.com"},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/proj-1.svc.id.goog/token", credSAToken, "proj-1.svc.id.goog"},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/" + long + "/token", credOtherPath, ""},
		{meta, get, "/computeMetadata/v1/instance/service-accounts/default/email", credOtherPath, ""},
		{meta, get, "/metadata/identity/oauth2/token", credSAToken, ""},
		{meta, get, "/metadata/attested/document", credIdentity, ""},
		{meta, get, "/metadata/instance", credOtherPath, ""},
		{meta, get, "/opc/v2/identity/key.pem", credRole, ""},
		{meta, get, "/opc/v2/instance/", credOtherPath, ""},
		{agent, get, "/v1/credentials", credRole, ""},
		{agent, get, "/v2/credentials/7b6d3a52-1111-2222-3333-444455556666", credRole, ""},
		{agent, get, "/v2/metadata", credOtherPath, ""},
		{meta, get, "/v1/credentials", credOtherPath, ""},
		{meta, get, "/", credOtherPath, ""},
		{meta, get, "", credUnread, ""},
	} {
		if got := credentialPath(c.source, c.method, c.path); got.path != c.want || got.identity != c.identity {
			t.Errorf("%s: %v %q, want %v %q", c.path, got.path, got.identity, c.want, c.identity)
		}
	}
}

type fakeCreds struct {
	next   bpf.NodeCredAccess
	lost   bpf.NodeCredLost
	closed bool
}

func (f *fakeCreds) Next() (bpf.NodeCredAccess, error) {
	n := f.next
	f.next = bpf.NodeCredAccess{}
	return n, nil
}
func (f *fakeCreds) Lost() (bpf.NodeCredLost, error)  { return f.lost, nil }
func (f *fakeCreds) RunTime() (time.Duration, uint64) { return 0, 0 }
func (f *fakeCreds) MapBytes() uint64                 { return 1 << 18 }
func (f *fakeCreds) Close() error                     { f.closed = true; return nil }

func credentialed(t *testing.T, untold bpf.NodeCredUntold, fails error) (*Recorder, *credentials, *[]*fakeCreds) {
	made := &[]*fakeCreds{}
	r, _ := startsNode(t, Options{Budget: Budget{Cooldown: time.Minute}, creds: func() (credTracer, bpf.NodeCredUntold, error) {
		if fails != nil {
			return nil, untold, fails
		}
		*made = append(*made, &fakeCreds{})
		return (*made)[len(*made)-1], untold, nil
	}}, func() (startupTracer, error) { return &fakeStarts{made: make(chan struct{}, 1)}, nil })
	r.owners.netnsOf = func(int) (uint32, time.Duration, error) { return 100, 0, nil }
	r.mu.Lock() // the governor asks for it
	r.credentials = newCredentials(r)
	r.mu.Unlock()
	r.credentials.open()
	return r, r.credentials, made
}

const roles = "/latest/meta-data/iam/security-credentials/"

func (s *credentials) requested(cgroup uint64, comm string, netns uint32, method bpf.NodeCredMethod, path string, n uint64, ago time.Duration) bpf.NodeCredRequest {
	at := uint64(s.r.clock.now().Add(-ago).Sub(s.r.clock.base))
	return bpf.NodeCredRequest{NodeCredBy: bpf.NodeCredBy{CgroupID: cgroup, NetNS: netns, Comm: comm}, To: bpf.NodeCredEndpoints[0],
		Method: method, Path: path, NodeCredSeen: bpf.NodeCredSeen{Count: n, First: at, Last: at}}
}

func (s *credentials) turnNow() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.turn(s.r.clock.now())
}

func TestCredentialAccess(t *testing.T) {
	r, s, made := credentialed(t, bpf.NodeCredUntold{}, nil)
	f := (*made)[0]
	secret := strings.Repeat("Zx9", 30)
	f.next = bpf.NodeCredAccess{Requests: []bpf.NodeCredRequest{
		s.requested(7, "aws", 200, bpf.NodeCredGet, roles+"node-role", 2, time.Second),
		s.requested(7, "aws", 200, bpf.NodeCredPut, "/latest/api/token", 1, 2*time.Second),
		s.requested(8, "curl", 100, bpf.NodeCredGet, roles+"node-role", 1, 3*time.Second),
		s.requested(8, "curl", 0, bpf.NodeCredGet, roles+secret, 1, 5*time.Second),
		s.requested(8, "curl", 0, bpf.NodeCredGet, "/"+secret, 1, 4*time.Second),
	}, Opens: []bpf.NodeCredOpen{{NodeCredBy: bpf.NodeCredBy{CgroupID: 9, NetNS: 200, Comm: "app"}, File: bpf.NodeCredFiles[0],
		NodeCredSeen: bpf.NodeCredSeen{Count: 3, First: 1, Last: 2}}}}
	s.turnNow()
	f.next = bpf.NodeCredAccess{Requests: []bpf.NodeCredRequest{s.requested(7, "aws", 200, bpf.NodeCredGet, roles+"node-role", 5, 0)}}
	f.lost = bpf.NodeCredLost{Requests: 3, Opens: 4}
	res := r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{})
	find := func(cgroup uint64, path pb.NodeCredentialPath) *pb.NodeCredentialAccess {
		for _, a := range res.Accesses {
			if a.Owner.CgroupId == cgroup && a.Path == path {
				return a
			}
		}
		t.Fatalf("no %v of %d in %v", path, cgroup, res.Accesses)
		return nil
	}
	if a := find(7, credRole); a != res.Accesses[0] || a.Count != 7 || a.IdentityName != "node-role" || a.Comm != "aws" || a.Place != "169.254.169.254" ||
		a.Token != pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_REQUESTED || a.HostNetwork == nil || *a.HostNetwork ||
		a.Source != pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_METADATA || !a.LastSeen.AsTime().After(a.FirstSeen.AsTime()) {
		t.Errorf("with a session, over two intervals: %v", a)
	}
	if a := find(7, credSession); a.Token != 0 {
		t.Errorf("the token's own request: %v", a)
	}
	if a := find(8, credRole); a.Token != pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_UNKNOWN || a.HostNetwork == nil || !*a.HostNetwork {
		t.Errorf("with none seen, on the machine's network: %v", a)
	}
	if a := find(8, credOtherPath); a.Count != 2 || a.HostNetwork != nil || a.LastSeen.AsTime().Sub(a.FirstSeen.AsTime()).Round(time.Millisecond) != time.Second {
		t.Errorf("two paths of one class are a row: %v", a)
	}
	if a := find(9, 0); a.Source != pb.NodeCredentialSource_NODE_CREDENTIAL_SOURCE_TOKEN_FILE || a.Place != "/secrets/kubernetes.io/serviceaccount/token" || a.Count != 3 {
		t.Errorf("a file: %v", a)
	}
	if b, _ := protojson.Marshal(res); strings.Contains(string(b), "Zx9") {
		t.Errorf("a path is told: %s", b)
	}
	if res.LostRequests != 3 || res.LostOpens != 4 || res.WatchedNs == 0 || res.NotWatched != 0 {
		t.Errorf("%v", res)
	}
	if res = r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{CgroupIds: []uint64{9}}); len(res.Accesses) != 1 || res.Accesses[0].Owner.CgroupId != 9 {
		t.Errorf("of one: %v", res.Accesses)
	}
	if res = r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{Top: 1}); len(res.Accesses) != 1 || res.Omitted != 4 {
		t.Errorf("top: %d, %d omitted", len(res.Accesses), res.Omitted)
	}
}

func TestASessionTokenIsGoodForSixHours(t *testing.T) {
	r, s, made := credentialed(t, bpf.NodeCredUntold{}, nil)
	f := (*made)[0]
	token := func(cgroup uint64) pb.NodeCredentialToken {
		s.turnNow()
		for _, a := range r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{CgroupIds: []uint64{cgroup}}).Accesses {
			if a.Path == credRole {
				return a.Token
			}
		}
		return 0
	}
	// After the request, in the same interval, is not before it.
	f.next.Requests = []bpf.NodeCredRequest{s.requested(7, "a", 1, bpf.NodeCredGet, roles+"r", 1, 2*time.Second), s.requested(7, "a", 1, bpf.NodeCredPut, "/latest/api/token", 1, time.Second)}
	if got := token(7); got != pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_UNKNOWN {
		t.Errorf("a token asked for later: %v", got)
	}
	s.mu.Lock()
	s.sessions[8] = s.r.clock.now().Add(-7 * time.Hour)
	s.sessions[9] = s.r.clock.now().Add(-5 * time.Hour)
	s.mu.Unlock()
	f.next.Requests = []bpf.NodeCredRequest{s.requested(8, "a", 1, bpf.NodeCredGet, roles+"r", 1, 0), s.requested(9, "a", 1, bpf.NodeCredGet, roles+"r", 1, 0)}
	if got := token(8); got != pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_UNKNOWN {
		t.Errorf("one that has run out: %v", got)
	}
	if got := token(9); got != pb.NodeCredentialToken_NODE_CREDENTIAL_TOKEN_REQUESTED {
		t.Errorf("one that has not: %v", got)
	}
	if _, kept := s.sessions[8]; kept {
		t.Error("one that has run out is kept")
	}
}

func TestCredentialsWithinTheBudget(t *testing.T) {
	r, s, made := credentialed(t, bpf.NodeCredUntold{Opens: "no such hook"}, nil)
	if got := s.untold(); len(got) != 1 || !strings.Contains(got[0], "no such hook") {
		t.Errorf("untold: %q", got)
	}
	(*made)[0].next.Requests = []bpf.NodeCredRequest{s.requested(7, "a", 1, bpf.NodeCredGet, roles+"r", 1, 0)}
	if !s.spare() || s.spare() {
		t.Error("it is given up once")
	}
	s.step(r.clock.now())
	res := r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{})
	if !(*made)[0].closed || res.NotWatched != wasShed || len(res.Sheds) != 1 || res.Sheds[0].To != nil || len(res.Accesses) != 1 || s.mapped() != 0 || s.spare() {
		t.Errorf("shed, with what it had seen: %v", res)
	}
	s.step(r.clock.now().Add(time.Hour))
	if res = r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{}); len(*made) != 2 || res.NotWatched != 0 || res.Sheds[0].To == nil || res.FilesNotTold != "no such hook" {
		t.Errorf("back: %v", res)
	}

	r, s, _ = credentialed(t, bpf.NodeCredUntold{}, errors.New("no BTF"))
	if res = r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{}); res.NotWatched != pb.NodeCountAbsence_NODE_COUNT_ABSENCE_UNSUPPORTED_KERNEL || res.NotWatchedDetail != "no BTF" || res.From != nil || s.spare() {
		t.Errorf("not on this kernel: %v", res)
	}
	r, _, _ = credentialed(t, bpf.NodeCredUntold{}, nil)
	r.mu.Lock()
	r.credentials = nil
	r.mu.Unlock()
	if res = r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{}); res.NotWatched != pb.NodeCountAbsence_NODE_COUNT_ABSENCE_DISABLED {
		t.Errorf("not asked for: %v", res)
	}
}

func TestQuietIntervalsAreOne(t *testing.T) {
	r, s, made := credentialed(t, bpf.NodeCredUntold{}, nil)
	for range 5 {
		s.turnNow()
	}
	(*made)[0].next.Requests = []bpf.NodeCredRequest{s.requested(7, "a", 1, bpf.NodeCredGet, roles+"r", 1, 0)}
	s.turnNow()
	s.turnNow()
	if len(s.past) != 3 || !s.past[0].to.Equal(s.past[1].from) || !s.past[1].to.Equal(s.past[2].from) {
		t.Errorf("%d intervals", len(s.past))
	}
	res := r.ReadCredentialAccess(&pb.ReadCredentialAccessRequest{To: timestamppb.New(s.past[0].to.Add(-time.Nanosecond))})
	if len(res.Accesses) != 0 {
		t.Errorf("a window before it: %v", res.Accesses)
	}
	if CheckCredentialAccess(&pb.ReadCredentialAccessRequest{Top: mostAccesses + 1}) == nil {
		t.Error("top has no bound")
	}
}
