//go:build unix && !linux

package server

import (
	"context"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

// interactiveShell wraps a shell process attached via pipes (pure stdlib, zero CGO,
// portable across Linux, macOS, and BSD). If real PTY allocation is added via platform
// ioctls later, callers already handle Mode == "pty" | "pipe".
type interactiveShell struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	mode      string
	ptyOK     bool
	closeOnce sync.Once
}

func platformPTYAvailable() bool {
	return false
}

func startInteractiveShell(ctx context.Context, workDir string, cols, rows int) (*interactiveShell, error) {
	shell := os.Getenv("SHELL")
	if shell == "" {
		if _, err := os.Stat("/bin/bash"); err == nil {
			shell = "/bin/bash"
		} else {
			shell = "/bin/sh"
		}
	}
	cmd := exec.CommandContext(ctx, shell, "-i")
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
		ptyOK:  false,
	}, nil
}

func (s *interactiveShell) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *interactiveShell) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *interactiveShell) Resize(cols, rows int) error { return nil }
func (s *interactiveShell) Mode() string                { return s.mode }
func (s *interactiveShell) Close() error {
	s.closeOnce.Do(func() {
		_ = s.stdin.Close()
		_ = s.stdout.Close()
		if s.cmd.Process != nil {
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
		}
		_ = s.cmd.Wait()
	})
	return nil
}
