//go:build !linux

package serve

import (
	"context"
	"errors"
)

// RunCommand needs a cgroup to follow the command's tree in (#226), and only
// Linux has one.
func RunCommand(context.Context, CommandOptions) (*CommandRun, error) {
	return nil, errors.New("ptop -- <command> needs Linux: the command's tree is followed through a cgroup")
}
