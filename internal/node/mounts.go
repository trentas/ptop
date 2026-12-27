package node

import (
	"os"
	"strings"
)

// mounted is a filesystem on a block device, as /proc/<pid>/mountinfo has it.
type mounted struct {
	device   string // "major:minor"
	fs       string
	readonly bool   // the filesystem itself, not a mount of it
	id       string // of one of its mounts
}

// mountTable follows which filesystems are read-only. The ones that become so
// by themselves say it in the kernel's log, some in words ptop does not know.
type mountTable struct {
	read func() ([]byte, error)
	was  map[string]mounted // by device
}

// machineMounts is the mount table of the machine's first process, or where
// ptop cannot see that one its own.
func machineMounts() ([]byte, error) {
	b, err := os.ReadFile("/proc/1/mountinfo")
	if err != nil {
		return os.ReadFile("/proc/self/mountinfo")
	}
	return b, nil
}

// refresh returns the filesystems that are read-only and were not. One mounted
// anew is another, whatever was on its device before.
func (t *mountTable) refresh() (gone []mounted) {
	b, err := t.read()
	if err != nil {
		return nil
	}
	now := map[string]mounted{}
	for line := range strings.Lines(string(b)) {
		m, ok := parseMount(line)
		if !ok {
			continue
		}
		was, seen := t.was[m.device]
		if _, have := now[m.device]; have && was.id != m.id {
			continue // another of its mounts
		}
		now[m.device] = m
		if seen && was.id == m.id && m.readonly && !was.readonly {
			gone = append(gone, m)
		}
	}
	t.was = now
	return gone
}

// parseMount reads a line of mountinfo: "36 35 98:0 /mnt1 /mnt2 rw,noatime
// master:1 - ext3 /dev/root rw,errors=continue". A filesystem on no block
// device has major 0.
func parseMount(line string) (m mounted, ok bool) {
	mount, sb, ok := strings.Cut(line, " - ")
	f, s := strings.Fields(mount), strings.Fields(sb)
	if !ok || len(f) < 6 || len(s) < 3 || strings.HasPrefix(f[2], "0:") {
		return m, false
	}
	options := s[len(s)-1]
	return mounted{device: f[2], fs: s[0], id: f[0], readonly: options == "ro" || strings.HasPrefix(options, "ro,")}, true
}
