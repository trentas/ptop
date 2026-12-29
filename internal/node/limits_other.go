//go:build !linux

package node

import "errors"

func enterNetns([]netnsAt, func(netnsAt, netView, error)) error {
	return errors.New("node mode runs on Linux")
}
