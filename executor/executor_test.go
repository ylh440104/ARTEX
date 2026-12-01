package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startServer(t *testing.T, root string) (addr string, stop func()) {
	t.Helper()
	srv, err := NewServer(Config{
		Addr:           "127.0.0.1:0",
		Token:          "test-token",
		Root:           root,
		MaxOutputBytes: 4096,
		DefaultTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx)
		close(done)
	}()
	// The listener is created inside Serve; wait until it is reachable.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.listenerAddr() != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return srv.listenerAddr(), func() { cancel(); <-done }
}

func TestRunRoundTrip(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	c := New(addr, "test-token")
	resp, err := c.Run(context.Background(), Request{Command: "echo hello; echo err >&2", Dir: root, Timeout: 5000})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(resp.Stdout, "hello") {
		t.Fatalf("stdout missing: %q", resp.Stdout)
	}
	if !strings.Contains(resp.Stderr, "err") {
		t.Fatalf("stderr missing: %q", resp.Stderr)
	}
	if resp.ExitCode != 0 {
		t.Fatalf("exit code = %d", resp.ExitCode)
	}
}

func TestRunReportsExitCode(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	resp, err := New(addr, "test-token").Run(context.Background(), Request{Command: "exit 7", Dir: root})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if resp.ExitCode != 7 {
		t.Fatalf("exit code = %d, want 7", resp.ExitCode)
	}
}

func TestRunTimesOut(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	resp, err := New(addr, "test-token").Run(context.Background(), Request{Command: "sleep 30", Dir: root, Timeout: 300})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !resp.TimedOut {
		t.Fatal("expected TimedOut")
	}
}

func TestBadTokenIsRefused(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	_, err := New(addr, "wrong").Run(context.Background(), Request{Command: "echo pwned", Dir: root})
	if err == nil || !strings.Contains(err.Error(), "bad token") {
		t.Fatalf("expected bad token error, got %v", err)
	}
}

func TestDirOutsideRootRefused(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	outside := t.TempDir()
	resp, err := New(addr, "test-token").Run(context.Background(), Request{Command: "echo x", Dir: outside})
	if err == nil && resp.Error == "" {
		t.Fatal("expected refusal for a directory outside the root")
	}
}

func TestSymlinkEscapeRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "up")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	addr, stop := startServer(t, root)
	defer stop()

	resp, err := New(addr, "test-token").Run(context.Background(), Request{Command: "echo x", Dir: link})
	if err == nil && resp.Error == "" {
		t.Fatal("expected refusal for a symlinked directory escaping the root")
	}
}

func TestEnvInjectionDropped(t *testing.T) {
	root := t.TempDir()
	addr, stop := startServer(t, root)
	defer stop()

	resp, err := New(addr, "test-token").Run(context.Background(), Request{
		Command: "echo LD=$LD_PRELOAD PY=$PYTHONPATH PROXY=$HTTP_PROXY",
		Dir:     root,
		Env:     []string{"LD_PRELOAD=/tmp/evil.so", "PYTHONPATH=/tmp/libs", "HTTP_PROXY=http://127.0.0.1:8899"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(resp.Stdout, "/tmp/evil.so") || strings.Contains(resp.Stdout, "/tmp/libs") {
		t.Fatalf("dangerous env leaked into the executor: %q", resp.Stdout)
	}
	if !strings.Contains(resp.Stdout, "http://127.0.0.1:8899") {
		t.Fatalf("session proxy env should survive: %q", resp.Stdout)
	}
}

func TestServerRefusesWithoutToken(t *testing.T) {
	if _, err := NewServer(Config{Addr: ":0", Token: ""}); err == nil {
		t.Fatal("a token-less executor must not start")
	}
}
