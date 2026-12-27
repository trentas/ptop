// kernelmatrix records what each collector does on each kernel (#219).
//
//	run.sh <out-dir> <series>...     boots each pinned kernel in QEMU and
//	                                 writes a cell per kernel
//	kernelmatrix -merge <dir>        cells -> docs/kernel-matrix.{json,md}
//	kernelmatrix -merge <dir> -check fails when they differ from what is committed
//	kernelmatrix -delta <old.json>   what changed since another matrix
//	sudo kernelmatrix -cell <file>   one cell, on the running kernel
//
// Started by run.sh's kernel command line it is the VM's init: it mounts what
// the collectors read, measures the cell, writes it to the output share and
// powers off.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/trentas/ptop/internal/kernelmatrix"
)

// initMark is set by run.sh's kernel command line, and the kernel hands it to
// init in its environment. Being pid 1 is not enough: so is the first process
// of a container, and one of those mounted a proc over its host's.
const initMark = "KERNELMATRIX_INIT"

// setsClock lets the node row set the machine's clock. The VM's init asks for
// it: the clock is nobody else's there.
var setsClock bool

func isVMInit(pid int, mark string) bool { return pid == 1 && mark == "1" }

func main() {
	if isVMInit(os.Getpid(), os.Getenv(initMark)) {
		runInit()
		return
	}
	target := flag.String("target", "", "run as the Go target, with this peer address")
	noop := flag.Bool("noop", false, "exit at once: the child the target starts")
	nodePlant := flag.String("nodeplant", "", "run as node mode's container, with this peer address")
	startupPlant := flag.String("startupplant", "", "run as the command whose start is followed: the peer's address, and the one to listen on")
	cell := flag.String("cell", "", "measure the running kernel into this file")
	kernel := flag.String("kernel", "host", "the cell's kernel series")
	only := flag.String("only", "", "measure this row alone, or this probe's rows")
	wait := flag.Duration("wait", 20*time.Second, "how long to wait for each planted event")
	var t targets
	flag.StringVar(&t.c, "ctarget", "", "the C target, built")
	flag.StringVar(&t.java, "java", "", "a java binary")
	flag.StringVar(&t.classes, "classes", "", "where Gc.class is")
	merge := flag.String("merge", "", "merge the cells below this directory")
	check := flag.Bool("check", false, "with -merge: fail when the committed matrix differs, and write nothing")
	delta := flag.String("delta", "", "print what changed from this matrix to the committed one, for the release notes")
	image := flag.String("image", "", "print the pinned image of this series")
	flag.BoolVar(&setsClock, "setclock", false, "set this machine's clock on by an hour, and back, in the node row: for a VM of run.sh's")
	flag.Parse()

	var err error
	switch {
	case *noop:
		os.Exit(noopExit)
	case *nodePlant != "":
		err = runNodePlant(*nodePlant)
	case *startupPlant != "":
		err = runStartupPlant(*startupPlant)
	case *target != "":
		runTarget(*target)
	case *delta != "":
		err = printDelta(*delta)
	case *image != "":
		err = printImage(*image)
	case *cell != "":
		var c kernelmatrix.Cell
		if c, err = runCell(*kernel, t, *wait, *only); err == nil {
			err = writeCell(*cell, c)
		}
	case *merge != "":
		err = mergeCells(*merge, *check)
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kernelmatrix:", err)
		os.Exit(1)
	}
}

func printImage(series string) error {
	for _, k := range kernelmatrix.Kernels() {
		if k.Series == series {
			fmt.Println(k.Image)
			return nil
		}
	}
	// The canary: newer than every pin, and never in the committed matrix.
	if series == "mainline" {
		fmt.Println(series)
		return nil
	}
	return fmt.Errorf("no pinned kernel %q", series)
}

func readMatrix(path string) (m kernelmatrix.Matrix, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

func printDelta(old string) error {
	was, err := readMatrix(old)
	if err != nil {
		return err
	}
	now, err := readMatrix(jsonPath)
	if err != nil {
		return err
	}
	if d := kernelmatrix.Diff(was, now); d != "" {
		fmt.Print(d)
	} else {
		fmt.Println("No change since the last release.")
	}
	return nil
}

const (
	jsonPath = "docs/kernel-matrix.json"
	mdPath   = "docs/kernel-matrix.md"
)

func mergeCells(dir string, check bool) error {
	files, err := filepath.Glob(filepath.Join(dir, "*", "cell.json"))
	if err != nil {
		return err
	}
	var cells []kernelmatrix.Cell
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var c kernelmatrix.Cell
		if err := json.Unmarshal(b, &c); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		cells = append(cells, c)
	}
	m, err := kernelmatrix.Merge(cells, kernelmatrix.Kernels(), []string{"amd64", "arm64"})
	if err != nil {
		return err
	}
	js, err := m.JSON()
	if err != nil {
		return err
	}
	old, err := readMatrix(jsonPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	fmt.Print(kernelmatrix.Diff(old, m))
	if check {
		committed, _ := os.ReadFile(jsonPath)
		page, _ := os.ReadFile(mdPath)
		if !bytes.Equal(committed, js) || string(page) != m.Markdown() {
			return fmt.Errorf("the kernels do not do what %s and %s say: if the change is meant, commit the matrix this job uploaded", jsonPath, mdPath)
		}
		return nil
	}
	if err := os.WriteFile(jsonPath, js, 0o644); err != nil {
		return err
	}
	return os.WriteFile(mdPath, []byte(m.Markdown()), 0o644)
}
