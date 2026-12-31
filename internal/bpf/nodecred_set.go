package bpf

import (
	"fmt"
	"net/netip"
	"strings"
)

// Where a cloud identity's credentials are handed out (#225): the one list that the programs of
// nodecred.bpf.c match, each entry from the document beside it. Build-tag-free: internal/node
// reads it in both builds. An address or a file that is not here is not seen.

// NodeCredSource is what kind of place it is.
type NodeCredSource int

const (
	NodeCredMetadata   NodeCredSource = iota + 1 // the instance's metadata
	NodeCredContainer                            // an agent that gives a pod or a task its own
	NodeCredTokenFile                            // a token that kubelet mounts, to be exchanged for credentials
	NodeCredStaticFile                           // what an SDK or a command line keeps
	nodeCredHTTP       = 80
)

// NodeCredEndpoint is an address, on port 80.
type NodeCredEndpoint struct {
	Addr   netip.Addr
	Source NodeCredSource
}

// NodeCredEndpoints is what cred_addrs is filled with: an entry's id is its place, from 1.
var NodeCredEndpoints = []NodeCredEndpoint{
	// EC2: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
	// Compute Engine, and GKE's metadata server in its place:
	//   https://docs.cloud.google.com/compute/docs/metadata/querying-metadata
	// Azure: https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
	// Oracle: https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm
	{netip.MustParseAddr("169.254.169.254"), NodeCredMetadata},
	{netip.MustParseAddr("fd00:ec2::254"), NodeCredMetadata},      // EC2
	{netip.MustParseAddr("fd20:ce::254"), NodeCredMetadata},       // Compute Engine
	{netip.MustParseAddr("fd00:c1::a9fe:a9fe"), NodeCredMetadata}, // Oracle
	// Alibaba: https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata
	{netip.MustParseAddr("100.100.100.200"), NodeCredMetadata},
	// ECS: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html
	{netip.MustParseAddr("169.254.170.2"), NodeCredContainer},
	// EKS Pod Identity: https://docs.aws.amazon.com/eks/latest/userguide/pod-id-agent-setup.html
	{netip.MustParseAddr("169.254.170.23"), NodeCredContainer},
	{netip.MustParseAddr("fd00:ec2::23"), NodeCredContainer},
}

// NodeCredFile is a file, by how its path ends.
type NodeCredFile struct {
	Path   string
	Source NodeCredSource
}

// NodeCredFiles is what cred_names is made from: an entry's id is its place, from 1.
var NodeCredFiles = []NodeCredFile{
	// https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/
	{"/secrets/kubernetes.io/serviceaccount/token", NodeCredTokenFile},
	// https://docs.aws.amazon.com/eks/latest/userguide/pod-configuration.html
	{"/secrets/eks.amazonaws.com/serviceaccount/token", NodeCredTokenFile},
	// https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html
	{"/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token", NodeCredTokenFile},
	// https://azure.github.io/azure-workload-identity/docs/installation/mutating-admission-webhook.html
	{"/azure-identity-token", NodeCredTokenFile}, // the directories differ by version
	// https://docs.cloud.google.com/kubernetes-engine/fleet-management/docs/use-workload-identity
	{"/secrets/tokens/gcp-ksa/token", NodeCredTokenFile},
	// https://docs.aws.amazon.com/sdkref/latest/guide/file-location.html
	{"/.aws/credentials", NodeCredStaticFile},
	// https://docs.cloud.google.com/docs/authentication/application-default-credentials
	{"/.config/gcloud/application_default_credentials.json", NodeCredStaticFile},
	// https://docs.cloud.google.com/docs/authentication/gcloud has the directory. The names are
	// the command's own.
	{"/.config/gcloud/credentials.db", NodeCredStaticFile},
	{"/.config/gcloud/access_tokens.db", NodeCredStaticFile},
	// https://learn.microsoft.com/en-us/cli/azure/msal-based-azure-cli has the directory, and
	// the older of the two.
	{"/.azure/accessTokens.json", NodeCredStaticFile},
	{"/.azure/msal_token_cache.json", NodeCredStaticFile},
	// https://docs.oracle.com/en-us/iaas/Content/API/Concepts/sdkconfig.htm
	{"/.oci/config", NodeCredStaticFile},
	// https://www.alibabacloud.com/help/en/cli/configure-credentials
	{"/.aliyun/config.json", NodeCredStaticFile},
}

const (
	nodeCredNameBytes = 44  // NAME_BYTES
	nodeCredPathBytes = 192 // PATH_BYTES
)

// nodeCredNameKey mirrors struct name_key, and nodeCredNameStep struct name_step.
type nodeCredNameKey struct {
	State uint32
	Name  [nodeCredNameBytes]byte
}
type nodeCredNameStep struct {
	State uint32
	File  uint32
}

// nodeCredNames is the paths as the program walks them, from the file's own name up.
func nodeCredNames(files []NodeCredFile) (map[nodeCredNameKey]nodeCredNameStep, error) {
	out := map[nodeCredNameKey]nodeCredNameStep{}
	states := uint32(0)
	for id, f := range files {
		if !strings.HasPrefix(f.Path, "/") {
			return nil, fmt.Errorf("%s: not whole names", f.Path)
		}
		names := strings.Split(f.Path[1:], "/")
		state := uint32(0)
		for i := len(names) - 1; i >= 0; i-- {
			k := nodeCredNameKey{State: state}
			if n := names[i]; n == "" || len(n) >= nodeCredNameBytes || strings.HasPrefix(n, "..") {
				return nil, fmt.Errorf("%s: %q is no name that can be told", f.Path, n)
			}
			copy(k.Name[:], names[i])
			had, ok := out[k]
			switch {
			case i == 0 && ok, ok && had.File != 0:
				return nil, fmt.Errorf("%s: another path ends it, or ends in it", f.Path)
			case i == 0:
				out[k] = nodeCredNameStep{File: uint32(id + 1)}
			case !ok:
				states++
				had = nodeCredNameStep{State: states}
				out[k] = had
			}
			state = had.State
		}
	}
	return out, nil
}
