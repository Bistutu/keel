//go:build !unix

package server

import (
	"context"
	"errors"
)

type interactiveShell struct{}

func platformPTYAvailable() bool { return false }

func startInteractiveShell(ctx context.Context, workDir string, cols, rows int) (*interactiveShell, error) {
	return nil, errors.New("interactive shell is not supported on this platform")
}

func (s *interactiveShell) Read(p []byte) (int, error)  { return 0, errors.New("unsupported") }
func (s *interactiveShell) Write(p []byte) (int, error) { return 0, errors.New("unsupported") }
func (s *interactiveShell) Resize(cols, rows int) error { return nil }
func (s *interactiveShell) Mode() string                { return "pipe" }
func (s *interactiveShell) Close() error                { return nil }
