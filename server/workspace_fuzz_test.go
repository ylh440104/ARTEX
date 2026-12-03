package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzWsResolve asserts the invariant that matters for the workspace endpoints:
// whatever the caller passes, the resolved path either gets rejected or stays
// inside the workspace root. Run with:
//
//	go test ./server -run=^$ -fuzz=FuzzWsResolve -fuzztime=30s
func FuzzWsResolve(f *testing.F) {
	base := f.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "tasks", "1"), 0o755); err != nil {
		f.Fatal(err)
	}
	s := &Server{m: &Manager{dir: base}}

	for _, seed := range []string{
		"tasks/1/note.txt", "../etc/passwd", "/etc/passwd", "tasks/1/../../..",
		"", ".", "..", "tasks//1//x", "tasks/1/./../../x", "\x00", "tasks/1/%2e%2e/x",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, rel string) {
		got, ok := s.wsResolve(rel)
		if !ok {
			return
		}
		if got != base && !strings.HasPrefix(got, base+string(os.PathSeparator)) {
			t.Fatalf("%q escaped the workspace: %s", rel, got)
		}
	})
}
