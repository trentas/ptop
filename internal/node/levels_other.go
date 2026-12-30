//go:build !linux

package node

import "errors"

func statDisk(string, string) (diskLevel, error) { return diskLevel{}, errors.ErrUnsupported }

func statHeld(uint32, uint32) (heldFile, error) { return heldFile{}, errors.ErrUnsupported }
