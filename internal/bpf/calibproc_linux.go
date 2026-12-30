package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// calibRoundLimit is the longest wait for calibrationCalls calls: an emulated
// machine takes under a second.
const calibRoundLimit = 20 * time.Second

// openCalibFile is the calibration's executable, in memory. It is open for
// reading only: the kernel runs no file somebody can still write to.
func openCalibFile() (*os.File, error) {
	image, ok := calibELF(runtime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("no calibration program for %s", runtime.GOARCH)
	}
	// MFD_EXEC (6.3+) says it is to be run, which vm.memfd_noexec=1 wants said.
	fd, err := unix.MemfdCreate("ptop-calibration", unix.MFD_CLOEXEC|unix.MFD_EXEC)
	if errors.Is(err, unix.EINVAL) {
		fd, err = unix.MemfdCreate("ptop-calibration", unix.MFD_CLOEXEC)
	}
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	w := os.NewFile(uintptr(fd), "ptop-calibration")
	defer w.Close()
	if _, err := w.Write(image); err != nil {
		return nil, err
	}
	if err := w.Chmod(0o500); err != nil {
		return nil, err
	}
	return os.Open(calibPath(w))
}

// calibPath names an open file of this process, for whoever opens it by path.
func calibPath(f *os.File) string { return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd()) }

// calibProcess is the process a calibration measures (calibproc.go).
type calibProcess struct {
	file *os.File
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *os.File
}

func startCalibProcess() (*calibProcess, error) {
	file, err := openCalibFile()
	if err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		file.Close()
		return nil, err
	}
	defer w.Close()
	cmd := exec.Command(calibPath(file))
	cmd.Args = []string{"ptop-calibration"}
	cmd.Env, cmd.Dir, cmd.Stdout = []string{}, "/", w
	// Of its own group: a Ctrl-C is for ptop, which ends it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	in, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		file.Close()
		r.Close()
		return nil, fmt.Errorf("run the calibration process: %w", err)
	}
	return &calibProcess{file: file, cmd: cmd, in: in, out: r}, nil
}

func (p *calibProcess) pid() int { return p.cmd.Process.Pid }

// perCall is the smallest per-call time of a few rounds, by the process's own
// CPU clock: the trap is CPU time the thread spends in the kernel, and the clock
// does not count time the thread waited for a CPU. Wall time did, and on a busy
// host it read the trap a quarter too long, enough to put an estimate above
// everything the target used (#154).
func (p *calibProcess) perCall(body bool) (float64, error) {
	which := []byte{0}
	if body {
		which[0] = 1
	}
	var rounds []float64
	for range 5 {
		if _, err := p.in.Write(which); err != nil {
			return 0, p.ended(err)
		}
		if err := p.out.SetReadDeadline(time.Now().Add(calibRoundLimit)); err != nil {
			return 0, err
		}
		var clocks [4]int64 // two timespecs
		if err := binary.Read(p.out, binary.LittleEndian, &clocks); err != nil {
			return 0, p.ended(err)
		}
		ns := (clocks[2]-clocks[0])*int64(time.Second) + clocks[3] - clocks[1]
		rounds = append(rounds, float64(ns)/calibrationCalls)
	}
	return slices.Min(rounds), nil
}

// ended says how the process ended where it stopped answering, which is what
// there is to report, and the read's own error otherwise.
func (p *calibProcess) ended(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("the calibration process did not answer in %s", calibRoundLimit)
	}
	_ = p.cmd.Wait()
	return fmt.Errorf("the calibration process ended: %s", p.cmd.ProcessState)
}

func (p *calibProcess) close() {
	_ = p.in.Close()
	if p.cmd.ProcessState == nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
	}
	_ = p.out.Close()
	_ = p.file.Close()
}
