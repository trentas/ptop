//go:build linux && ebpf

package bpf

import (
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// TreeMembers is a command's tree followed in the kernel (#226), for a host
// where ptop cannot make the command a cgroup of its own. It is two maps ptop
// creates before any program loads: the members, which the lifecycle program
// keeps (its proc_tracked) and every other program filters on (target.bpf.h's
// ptop_tree), and the launch, which says which fork of ptop's is the command.
//
// The members are global pids: a process's leader from its fork, or from its
// exec for the root, until its last thread exits, and each other thread for
// its own life. So the tree holds what forks from it, whatever pid namespace
// a member enters, and nothing ptop does not start.
type TreeMembers struct {
	members *ebpf.Map
	arm     *ebpf.Map
	// ptop's own pid namespace, where Arm's tid is numbered.
	nsDev, nsIno uint64
}

// TreeMembersMax is how many tasks a tree holds at once, threads included: a
// build's parallel jobs and their compilers' threads. A fork past it is
// counted, as untracked, and its subtree goes unseen.
const TreeMembersMax = procTreeTrackedMax

// treeArm mirrors struct tree_arm in programs/proc.bpf.c, 32 bytes.
type treeArm struct {
	Dev   uint64
	Ino   uint64
	Tid   uint32
	Child uint32
	Root  uint32
	Pad   uint32
}

// NewTreeMembers makes an empty tree. Hand it to every loader in a Target
// (TargetTree) and to the lifecycle probe (OpenProcTracerTracking), then
// start the command between Arm and Disarm.
func NewTreeMembers() (*TreeMembers, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &st); err != nil {
		return nil, fmt.Errorf("stat ptop's pid namespace: %w", err)
	}
	members, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "ptop_tree", Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: TreeMembersMax,
	})
	if err != nil {
		return nil, fmt.Errorf("create the tree's members map: %w", err)
	}
	arm, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "proc_tree_arm", Type: ebpf.Array, KeySize: 4, ValueSize: 32, MaxEntries: 1,
	})
	if err != nil {
		members.Close()
		return nil, fmt.Errorf("create the tree's launch map: %w", err)
	}
	return &TreeMembers{members: members, arm: arm, nsDev: st.Dev, nsIno: st.Ino}, nil
}

// Arm names the thread about to start the command, by its tid in ptop's own
// pid namespace (unix.Gettid, on a locked thread). Its next fork that execs
// is the root. A fork of another thread meanwhile is not.
func (m *TreeMembers) Arm(tid int) error {
	a := treeArm{Dev: m.nsDev, Ino: m.nsIno, Tid: uint32(tid)}
	if err := m.arm.Update(uint32(0), &a, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("arm the tree's launch: %w", err)
	}
	return nil
}

// Disarm ends the launch, once the root's exec has been taken in or wait has
// passed, and returns the root's global pid: 0 when no fork of the armed
// thread execed, or the tree had no room for it.
//
// A started command's exec is taken in a moment after the start returns. The
// parent of a vfork wakes, and the close-on-exec pipe Go's start reads
// closes, when the new image replaces the old (begin_new_exec); the exec's
// tracepoint fires after (exec_binprm). The command runs none of its own
// instructions in between, so a start that returned is waited for, and a
// start that failed is not (wait 0).
func (m *TreeMembers) Disarm(wait time.Duration) (uint32, error) {
	deadline := time.Now().Add(wait)
	var a treeArm
	for {
		if err := m.arm.Lookup(uint32(0), &a); err != nil {
			return 0, fmt.Errorf("read the tree's launch: %w", err)
		}
		if a.Root != 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(100 * time.Microsecond)
	}
	if err := m.arm.Update(uint32(0), &treeArm{}, ebpf.UpdateAny); err != nil {
		return a.Root, fmt.Errorf("disarm the tree's launch: %w", err)
	}
	return a.Root, nil
}

// TreeLaunchWait bounds Disarm's wait for a started command's exec. It takes
// microseconds.
const TreeLaunchWait = time.Second

// Len counts the members now: tasks, threads included. A tree whose every
// task has exited holds none.
func (m *TreeMembers) Len() (int, error) {
	var k uint32
	var v uint8
	n := 0
	it := m.members.Iterate()
	for it.Next(&k, &v) {
		n++
	}
	if err := it.Err(); err != nil {
		return n, fmt.Errorf("read the tree's members: %w", err)
	}
	return n, nil
}

// replaceIn puts the members in place of spec's map called name, before the
// collection loads, so no program runs on a set of its own.
func (m *TreeMembers) replaceIn(spec *ebpf.CollectionSpec, name string, opts *ebpf.CollectionOptions) error {
	return replaceMap(spec, name, m.members, opts)
}

// Close releases ptop's handles. A program that loaded with the maps keeps
// them until it is closed itself.
func (m *TreeMembers) Close() {
	if m == nil {
		return
	}
	m.members.Close()
	m.arm.Close()
}

// replaceMap puts with in place of spec's map called name, sized as with is.
func replaceMap(spec *ebpf.CollectionSpec, name string, with *ebpf.Map, opts *ebpf.CollectionOptions) error {
	ms := spec.Maps[name]
	if ms == nil {
		return fmt.Errorf("%s missing from the BPF object", name)
	}
	ms.MaxEntries = with.MaxEntries()
	repl := map[string]*ebpf.Map{name: with}
	for k, v := range opts.MapReplacements {
		repl[k] = v
	}
	opts.MapReplacements = repl
	return nil
}
