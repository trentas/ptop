//go:build !linux || !ebpf

package main

import (
	"errors"
	"time"

	"github.com/trentas/ptop/internal/kernelmatrix"
)

const noopExit = 7

type targets struct{ c, java, classes string }

func runCell(string, targets, time.Duration, string) (kernelmatrix.Cell, error) {
	return kernelmatrix.Cell{}, errors.New("this build has no eBPF programs (build with -tags=ebpf on Linux)")
}
func writeCell(string, kernelmatrix.Cell) error { return nil }
func runTarget(string)                          {}
func runInit()                                  {}
func runNodePlant(string) error                 { return nil }
func runStartupPlant(string) error              { return nil }
