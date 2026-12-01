package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newWsServer builds the minimal Server needed by wsResolve (it only reads m.dir).
func newWsServer(t *testing.T, dir string) *Server {
	t.Helper()
	return &Server{m: &Manager{dir: dir}}
}

func TestWsResolveStaysInsideWorkspace(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "tasks", "7"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "tasks", "7", "note.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := newWsServer(t, base)

	if _, ok := s.wsResolve("tasks/7/note.txt"); !ok {
		t.Fatal("a normal path inside the workspace must resolve")
	}
	if _, ok := s.wsResolve("tasks/7/new.txt"); !ok {
		t.Fatal("a new file under an existing directory must resolve")
	}
	// ".." is neutralised by rooting the request at "/", so these either get
	// rejected or land inside the workspace. The invariant under test is the
	// second one: a resolved path never escapes the base directory.
	for _, in := range []string{"../etc/passwd", "tasks/../../etc/passwd", "/etc/passwd", "a/../../../../etc/shadow"} {
		got, ok := s.wsResolve(in)
		if ok && got != base && !strings.HasPrefix(got, base+string(os.PathSeparator)) {
			t.Fatalf("%q escaped the workspace: %s", in, got)
		}
	}
}

func TestWsResolveRejectsSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "jwt.key")
	if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "tasks", "7"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A symlink created inside the workspace (by the agent, or dropped by a
	// target artifact) must not become a window into the host filesystem.
	link := filepath.Join(base, "tasks", "7", "leak")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	linkDir := filepath.Join(base, "tasks", "7", "up")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatal(err)
	}

	s := newWsServer(t, base)
	if _, ok := s.wsResolve("tasks/7/leak"); ok {
		t.Fatal("symlink to a file outside the workspace must be rejected")
	}
	if _, ok := s.wsResolve("tasks/7/up/jwt.key"); ok {
		t.Fatal("symlinked directory escaping the workspace must be rejected")
	}
	if _, ok := s.wsResolve("tasks/7/up/newfile"); ok {
		t.Fatal("writing through an escaping symlinked directory must be rejected")
	}
}

func TestWsResolveAllowsSymlinkInsideWorkspace(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "tasks", "7"), 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "tasks", "7", "real.txt")
	if err := os.WriteFile(real, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "alias.txt")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	s := newWsServer(t, base)
	if _, ok := s.wsResolve("alias.txt"); !ok {
		t.Fatal("a symlink that stays inside the workspace must resolve")
	}
}
