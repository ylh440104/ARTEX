package tool

import (
	"strings"
	"testing"
)

func contains(env []string, want string) bool {
	for _, kv := range env {
		if kv == want {
			return true
		}
	}
	return false
}

func anyHasPrefix(env []string, prefix string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

func TestSandboxDropsOperatorSecrets(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	t.Setenv("ARTEX_PG_DSN", "postgres://user:secret@db/artex")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-leak")
	t.Setenv("OPENAI_API_KEY", "sk-openai-leak")
	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("PYTHONPATH", "/tmp/target/libs")

	env := sandboxEnv(nil)

	for _, secret := range []string{"ARTEX_PG_DSN=", "ANTHROPIC_API_KEY=", "OPENAI_API_KEY=", "LD_PRELOAD="} {
		if anyHasPrefix(env, secret) {
			t.Fatalf("sandbox leaked %s into the child environment", strings.TrimSuffix(secret, "="))
		}
	}
	if contains(env, "PYTHONPATH=/tmp/target/libs") {
		t.Fatal("sandbox kept an attacker-controlled PYTHONPATH")
	}
}

func TestSandboxPinsGitConfig(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	env := sandboxEnv(nil)

	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0=/dev/null",
		"GIT_CONFIG_KEY_1=core.fsmonitor",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sandbox missing git pin %q", want)
		}
	}
}

func TestSandboxForcesPythonRuntime(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	env := sandboxEnv(nil)

	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"PYTHONPYCACHEPREFIX=/tmp/.artex-pycache",
		"PYTHONSAFEPATH=1",
		"PYTHONNOUSERSITE=1",
		"PIP_CONFIG_FILE=/etc/pip.conf",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("sandbox missing python pin %q", want)
		}
	}
}

func TestSandboxKeepsSessionEnvButNotInjectionKeys(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	env := sandboxEnv([]string{"HTTP_PROXY=http://127.0.0.1:8888", "BASH_ENV=/tmp/target/env.sh"})

	if !contains(env, "HTTP_PROXY=http://127.0.0.1:8888") {
		t.Fatal("sandbox dropped a benign session proxy setting")
	}
	if anyHasPrefix(env, "BASH_ENV=") {
		t.Fatal("sandbox accepted BASH_ENV from the session, which re-opens code execution")
	}
}

func TestSandboxDefaultsToUntrustedRootsFromEnv(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	t.Setenv("AGENT_SANDBOX_UNTRUSTED_ROOTS", "/app/data/tasks:/tmp/target")
	env := sandboxEnv(nil)

	if !contains(env, "ARTEX_UNTRUSTED_ROOTS=/app/data/tasks:/tmp/target") {
		t.Fatal("sandbox did not propagate the untrusted roots to the interpreter guard")
	}
}
