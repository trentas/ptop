package node

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// What a request to a metadata address was for (#225). The documents are beside the addresses,
// in internal/bpf/nodecred_set.go. The path itself goes no further than here: it can have
// anything in it.

const (
	credRoleList  = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_ROLE_LIST
	credRole      = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_ROLE_CREDENTIALS
	credSAToken   = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_SA_TOKEN
	credIdentity  = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_SA_IDENTITY
	credSession   = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_SESSION_TOKEN
	credOtherPath = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_OTHER
	credUnread    = pb.NodeCredentialPath_NODE_CREDENTIAL_PATH_UNREAD
)

// credFor is a request's class, the name its path has, and whether a session's token goes with
// such a request.
type credFor struct {
	path     pb.NodeCredentialPath
	identity string
	sessions bool
}

var (
	// https://docs.aws.amazon.com/IAM/latest/APIReference/API_Role.html
	roleName = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
	// "default", a number, an address, or the pool that a cluster's own go by on GKE:
	// https://docs.cloud.google.com/iam/docs/service-accounts-create
	accountName = regexp.MustCompile(`^(default|[0-9]{1,30}|[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,80}\.gserviceaccount\.com|[a-z0-9][a-z0-9.:-]{0,80}\.svc\.id\.goog)$`)
	// "latest", "1.0" or a day.
	metadataVersion = regexp.MustCompile(`^(latest|1\.0|20[0-9]{2}-[0-9]{2}-[0-9]{2})$`)
)

// credentialPath reads a path, which has no query. Nothing of one that is not known is told.
func credentialPath(source bpf.NodeCredSource, method bpf.NodeCredMethod, path string) credFor {
	other := credFor{path: credOtherPath}
	if path == "" {
		return credFor{path: credUnread}
	}
	path, err := url.PathUnescape(path)
	if err != nil {
		return other
	}
	var at []string
	for _, p := range strings.Split(path, "/") {
		if p != "" { // servers take // for /
			at = append(at, p)
		}
	}
	under := func(prefix ...string) ([]string, bool) {
		if len(at) < len(prefix) {
			return nil, false
		}
		for i, p := range prefix {
			if p != "" && at[i] != p {
				return nil, false
			}
		}
		return at[len(prefix):], true
	}
	if source == bpf.NodeCredContainer {
		// What follows is the id of the credentials: who has it can fetch them.
		if _, ok := under("", "credentials"); ok {
			return credFor{path: credRole}
		}
		return other
	}
	if len(at) > 0 && metadataVersion.MatchString(at[0]) { // EC2, and Alibaba
		if rest, ok := under("", "api", "token"); ok && len(rest) == 0 && method == bpf.NodeCredPut {
			return credFor{path: credSession}
		}
		if _, ok := under("", "dynamic", "instance-identity"); ok {
			return credFor{path: credIdentity, sessions: true}
		}
		for _, roles := range [][]string{{"", "meta-data", "iam", "security-credentials"}, {"", "meta-data", "ram", "security-credentials"},
			{"", "meta-data", "identity-credentials", "ec2", "security-credentials"}} {
			rest, ok := under(roles...)
			switch {
			case ok && len(rest) == 0:
				return credFor{path: credRoleList, sessions: true}
			case ok && len(rest) == 1 && roleName.MatchString(rest[0]):
				return credFor{path: credRole, identity: rest[0], sessions: true}
			}
		}
		return other
	}
	if rest, ok := under("computeMetadata", "", "instance", "service-accounts"); ok { // Compute Engine
		if len(rest) == 0 {
			return credFor{path: credRoleList}
		}
		if len(rest) != 2 || !accountName.MatchString(rest[0]) {
			return other
		}
		switch rest[1] {
		case "token":
			return credFor{path: credSAToken, identity: rest[0]}
		case "identity":
			return credFor{path: credIdentity, identity: rest[0]}
		}
		return other
	}
	if rest, ok := under("metadata", "identity", "oauth2", "token"); ok && len(rest) == 0 { // Azure
		return credFor{path: credSAToken}
	}
	if rest, ok := under("metadata", "attested", "document"); ok && len(rest) == 0 {
		return credFor{path: credIdentity}
	}
	if rest, ok := under("opc", "", "identity"); ok && len(rest) == 1 { // Oracle: a certificate, and its key
		return credFor{path: credRole}
	}
	return other
}
