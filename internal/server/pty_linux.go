//go:build linux

package server

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// Linux asm-generic PTY ioctl numbers (identical across amd64, arm64, arm, 386, riscv64).
const (
	tiocsptlck = 0x40045431
	tiocgptn   = 0x80045430
	tiocswinsz = 0x5414
)

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

type interactiveShell struct {
	cmd    *exec.Cmd
	ptmx   *os.File
	stdin  io.WriteCloser
	stdout io.ReadCloser
	mode   string
	once   sync.Once
}

func platformPTYAvailable() bool {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		return false
	}
	if st, err := os.Stat("/dev/pts"); err != nil || !st.IsDir() {
		return false
	}
	return true
}

func preferredShell() string {
	shell := os.Getenv("SHELL")
	if shell == "" {
		if _, err := os.Stat("/bin/bash"); err == nil {
			shell = "/bin/bash"
		} else {
			shell = "/bin/sh"
		}
	}
	return shell
}

func startInteractiveShell(ctx context.Context, workDir string, cols, rows int) (*interactiveShell, error) {
	sh, err := startLinuxPTY(ctx, workDir, cols, rows)
	if err == nil {
		return sh, nil
	}
	// Graceful fallback to piped interactive shell in restricted containers where /dev/ptmx is blocked.
	return startLinuxPipeShell(ctx, workDir)
}

func startLinuxPTY(ctx context.Context, workDir string, cols, rows int) (*interactiveShell, error) {
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	cleanupPtmx := true
	defer func() {
		if cleanupPtmx {
			_ = ptmx.Close()
		}
	}()

	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), uintptr(tiocsptlck), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		return nil, errno
	}
	var ptn uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, ptmx.Fd(), uintptr(tiocgptn), uintptr(unsafe.Pointer(&ptn))); errno != 0 {
		return nil, errno
	}
	slavePath := fmt.Sprintf("/dev/pts/%d", ptn)
	slave, err := os.OpenFile(slavePath, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer slave.Close()

	if cols > 0 && rows > 0 {
		setWinsize(ptmx.Fd(), cols, rows)
	}

	cmd := exec.CommandContext(ctx, preferredShell(), "-i")
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cleanupPtmx = false
	return &interactiveShell{
		cmd:    cmd,
		ptmx:   ptmx,
		stdin:  ptmx,
		stdout: ptmx,
		mode:   "pty",
	}, nil
}

func startLinuxPipeShell(ctx context.Context, workDir string) (*interactiveShell, error) {
	cmd := exec.CommandContext(ctx, preferredShell(), "-i")
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	_ = pw.Close()
	return &interactiveShell{
		cmd:    cmd,
		stdin:  stdin,
		stdout: pr,
		mode:   "pipe",
	}, nil
}

func setWinsize(fd uintptr, cols, rows int) error {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	if cols > 500 {
		cols = 500
	}
	if rows > 500 {
		rows = 500
	}
	ws := winsize{Row: uint16(rows), Col: uint16(cols)}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(tiocswinsz), uintptr(unsafe.Pointer(&ws))); errno != 0 {
		return errno
	}
	return nil
}

func (s *interactiveShell) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *interactiveShell) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *interactiveShell) Resize(cols, rows int) error {
	if s.ptmx == nil {
		return nil
	}
	return setWinsize(s.ptmx.Fd(), cols, rows)
}
func (s *interactiveShell) Mode() string { return s.mode }
func (s *interactiveShell) Close() error {
	s.once.Do(func() {
		if s.ptmx != nil {
			_ = s.ptmx.Close()
		} else {
			_ = s.stdin.Close()
			_ = s.stdout.Close()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		}
		if s.cmd != nil {
			_ = s.cmd.Wait()
		}
	})
	return nil
}
