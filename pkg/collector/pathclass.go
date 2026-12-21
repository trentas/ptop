package collector

import (
	"path"
	"strings"

	"github.com/trentas/ptop/internal/bpf"
)

// The class of a failed path call's path (#242). The syscalls probe reads the
// path where the call failed and looks it up in a trie of prefixes this file
// builds: the system directories, the target's kubelet volumes at their mount
// points, and "/" for every other absolute path. Build-tag-free, so the table
// is tested on any host.

// SystemDirs are the directories whose paths a failed path call's class calls
// "system": where a search for a program, a library or the system's own files
// moves on with ENOENT. Part of table ExpectedErrorsVersion: a directory moves
// in or out only by a commit that says why, and raises the version.
var SystemDirs = []string{
	"/bin", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32",
	"/proc", "/sbin", "/sys", "/usr",
}

// volumePoints are the target's mount points of kubelet volumes, of every
// plugin, sub-path mounts included: where a failed path call's class is
// "volume". A mount whose own mount point is in the kubelet's tree is the
// kubelet's, not the target's, as discoverVolumes says.
func volumePoints(target []mountEntry, hosts [][]mountEntry) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range target {
		if _, _, _, _, kubelet := kubeletMount(m.point); kubelet {
			continue
		}
		for _, hp := range hostPaths(m, hosts) {
			if _, _, _, _, ok := kubeletMount(hp); !ok {
				continue
			}
			if p := path.Clean(m.point); !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
			break
		}
	}
	return out
}

// pathClassEntries is what the trie holds: each system directory and each
// volume mount point as a prefix ending in '/', the longest that a path
// begins with deciding. So a volume mounted under /etc is a volume. "/" is
// "other" only when the target's mounts were read: without them a path
// outside the system directories could be in a volume, and stays
// unclassified. A prefix too long for the trie is left out, and so is a
// volume at "/".
func pathClassEntries(volumes []string, mountsRead bool) map[string]uint8 {
	out := map[string]uint8{}
	if mountsRead {
		out["/"] = bpf.PathClassOther
	}
	for _, d := range SystemDirs {
		out[d+"/"] = bpf.PathClassSystem
	}
	for _, v := range volumes {
		p := strings.TrimSuffix(path.Clean(v), "/") + "/"
		if p == "/" || len(p) >= bpf.PathClassLen {
			continue
		}
		out[p] = bpf.PathClassVolume
	}
	return out
}
