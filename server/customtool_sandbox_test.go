package server

import (
	"strings"
	"testing"
)

// Custom tools are agent-created, so their environment must never carry the
// server's secrets (PG DSN, LLM keys) nor arbitrary injectors.
func TestCustomToolEnvDropsSecrets(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://u:p@db/artex")
	t.Setenv("OPENAI_API_KEY", "sk-leak")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")

	env := customToolEnv([]string{
		"HTTP_PROXY=http://127.0.0.1:8899",
		"PYTHONPATH=/tmp/target/libs",
		"LD_PRELOAD=/tmp/evil.so",
	})
	joined := strings.Join(env, "\n")

	for _, secret := range []string{"ARTEX_PG_DSN", "OPENAI_API_KEY", "LD_PRELOAD", "PYTHONPATH"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("%s leaked into a custom tool environment", secret)
		}
	}
	if !strings.Contains(joined, "HTTP_PROXY=http://127.0.0.1:8899") {
		t.Fatal("the recording proxy setting must survive")
	}
	if !strings.Contains(joined, "HOME=/tmp") {
		t.Fatal("HOME must be pinned to a writable, unprivileged path")
	}
}

func TestCustomToolIdentityDefaultsToSandboxUser(t *testing.T) {
	t.Setenv("ARTEX_CUSTOM_TOOL_ROOT", "")
	t.Setenv("AGENT_SANDBOX_UID", "")
	uid, gid := customToolIdentity(0, 0)
	if uid != 10001 || gid != 10001 {
		t.Fatalf("expected the sandbox identity, got %d:%d", uid, gid)
	}

	// A per-task identity passed by the caller wins.
	uid, gid = customToolIdentity(20028, 20028)
	if uid != 20028 || gid != 20028 {
		t.Fatalf("per-task identity ignored: %d:%d", uid, gid)
	}

	// Explicit opt-out keeps root (documented escape hatch).
	t.Setenv("ARTEX_CUSTOM_TOOL_ROOT", "1")
	uid, gid = customToolIdentity(20028, 20028)
	if uid != 0 || gid != 0 {
		t.Fatalf("opt-out must keep root, got %d:%d", uid, gid)
	}
}
