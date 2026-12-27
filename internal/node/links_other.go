//go:build !linux

package node

import "errors"

func openLinks() (linkSocket, error) { return nil, errors.New("not on this system") }
