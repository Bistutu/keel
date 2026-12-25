//go:build linux

package server

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestLinuxPipeShellFallbackAndIdempotentClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sh, err := startLinuxPipeShell(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("startLinuxPipeShell: %v", err)
	}
	if sh.Mode() != "pipe" {
		t.Fatalf("expected mode=pipe, got %q", sh.Mode())
	}
	if err := sh.Resize(100, 30); err != nil {
		t.Fatalf("pipe Resize should be nil, got %v", err)
	}
	if _, err := sh.Write([]byte("echo KEEL_PIPE_OK\nexit\n")); err != nil {
		t.Fatalf("pipe Write: %v", err)
	}
	out, _ := io.ReadAll(sh)
	if !strings.Contains(string(out), "KEEL_PIPE_OK") {
		t.Fatalf("expected KEEL_PIPE_OK from pipe shell, got %q", string(out))
	}
	// Close must be safe to invoke multiple times.
	if err := sh.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := sh.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
