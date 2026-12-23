package serve

import (
	"errors"
	"os"

	"github.com/trentas/ptop/pkg/collector"
	pb "github.com/trentas/ptop/pkg/streampb"
)

// The ways a command can fail to run under RunCommand (#226). A shell exits
// 127 for the first and 126 for the second; ptop does the same, and 125 for
// a failure of its own, as env(1) and docker run do.
var (
	ErrCommandNotFound      = errors.New("command not found")
	ErrCommandNotExecutable = errors.New("command not executable")
	ErrNoTreeCgroup         = errors.New("no cgroup for the command")
	// ErrNoTreeMembers: the kernel could not follow the command's tree.
	ErrNoTreeMembers   = errors.New("the kernel cannot follow the command's tree")
	ErrNothingAttached = errors.New("nothing attached")
	// ErrInterrupted: ptop was told to stop while it attached, and did not
	// start the command.
	ErrInterrupted = errors.New("interrupted before the command started")
)

// Membership is how RunCommand tells a command's tree from the rest of the
// host (#226).
type Membership int

const (
	// MembershipAuto makes the command a cgroup of its own, and where ptop
	// may not, has the kernel follow the tree.
	MembershipAuto Membership = iota
	// MembershipCgroup makes the command a cgroup of its own, or fails.
	MembershipCgroup
	// MembershipTracking has the kernel follow the tree.
	MembershipTracking
)

// CommandOptions tunes a RunCommand.
type CommandOptions struct {
	// Membership picks how the tree is followed; the zero value prefers a
	// cgroup.
	Membership Membership
	// Args is the command and its arguments. Args[0] is looked up on PATH
	// unless it names a path.
	Args []string
	// Set says what to collect. The target is filled in: the command's tree.
	Set collector.SetConfig
	// Capture tunes the report: TopN, ListCap, JSONLPath and Build. Its For
	// is ignored, since the window is the command's life.
	Capture CaptureOptions
	// Stdin, Stdout and Stderr are the command's; nil gives it ptop's own.
	Stdin, Stdout, Stderr *os.File
	// Signals carries what ptop received while the command runs, for
	// forwardSignal to pass on.
	Signals <-chan os.Signal
	// Started, if set, receives the command's pid once it runs.
	Started chan<- int
}

// CommandRun is what became of the command.
type CommandRun struct {
	// Report covers the command's tree from its start to its exit. Its
	// Command carries the pid, the exit status and what outlived it.
	Report *pb.CaptureReport
	// State is what ptop's wait() read: ptop exits the same way.
	State *os.ProcessState
	// Cgroup is the cgroup the command ran in, and CgroupLeft says a process
	// that outlived the command still holds it. Empty when the kernel
	// followed the tree.
	Cgroup     string
	CgroupLeft bool
}
