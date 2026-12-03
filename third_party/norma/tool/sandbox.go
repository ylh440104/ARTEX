package tool

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"os/exec"
)

// Sandbox hardening for tool subprocesses.
//
// ARTEX-style agents execute commands chosen by an LLM against data controlled
// by the target. Both the command and the data are untrusted, so tool children
// must not inherit the operator's credentials nor the operator's privileges.
//
// The layer is opt-in and configured through the environment so the library
// stays usable outside a hardened deployment:
//
//	AGENT_SANDBOX=1                       enable the layer
//	AGENT_SANDBOX_UID / _GID              run children as this uid/gid (needs root)
//	AGENT_SANDBOX_HOME                    writable HOME for children (default /tmp)
//	AGENT_SANDBOX_UNTRUSTED_ROOTS         ':'-separated roots holding target data
//	AGENT_SANDBOX_ENV_ALLOW               extra env keys to keep from the parent
//	AGENT_SANDBOX_ALLOW_LOCAL_PIP=1       let pip build local directories again
//
// When enabled, children receive an allowlisted environment (never the full
// parent environment), hardened tool defaults, and a credential that is
// unrelated to the one running the agent.

const (
	envSandbox              = "AGENT_SANDBOX"
	envSandboxUID           = "AGENT_SANDBOX_UID"
	envSandboxGID           = "AGENT_SANDBOX_GID"
	envSandboxHome          = "AGENT_SANDBOX_HOME"
	envSandboxRoots         = "AGENT_SANDBOX_UNTRUSTED_ROOTS"
	envSandboxEnvAllow      = "AGENT_SANDBOX_ENV_ALLOW"
	envSandboxAllowLocalPip = "AGENT_SANDBOX_ALLOW_LOCAL_PIP"
)

// sandboxKeep are the parent variables a tool child may inherit. Everything else
// is dropped: API keys, database DSNs, signing keys and tool-injection knobs
// (PYTHONPATH, LD_PRELOAD, GIT_CONFIG_*, ...) never reach the child.
var sandboxKeep = []string{
	"PATH", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ", "TERM",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "NO_PROXY", "no_proxy",
	"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy",
	"PLAYWRIGHT_BROWSERS_PATH", "PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD",
}

// sandboxDrop are always removed, even when a caller explicitly passes them as
// session environment: they turn a trusted tool into an interpreter for
// attacker-chosen code.
var sandboxDrop = map[string]bool{
	"LD_PRELOAD":                  true,
	"LD_LIBRARY_PATH":             true,
	"LD_AUDIT":                    true,
	"PYTHONPATH":                  true,
	"PYTHONHOME":                  true,
	"PYTHONSTARTUP":               true,
	"PYTHONUSERBASE":              false,
	"PYTHONEXECUTABLE":            true,
	"BASH_ENV":                    true,
	"ENV":                         true,
	"CDPATH":                      true,
	"NODE_OPTIONS":                true,
	"PERL5OPT":                    true,
	"PERL5LIB":                    true,
	"RUBYOPT":                     true,
	"RUBYLIB":                     true,
	"GIT_CONFIG":                  true,
	"GIT_CONFIG_SYSTEM":           true,
	"GIT_CONFIG_GLOBAL":           true,
	"GIT_CONFIG_NOSYSTEM":         true,
	"GIT_DIR":                     true,
	"GIT_WORK_TREE":               true,
	"GIT_SSH":                     true,
	"GIT_SSH_COMMAND":             true,
	"GIT_EXEC_PATH":               true,
	"GIT_TEMPLATE_DIR":            true,
	"GIT_ALLOW_PROTOCOL":          true,
	"GIT_PROTOCOL_FROM_USER":      true,
	"AWS_CONFIG_FILE":             true,
	"AWS_SHARED_CREDENTIALS_FILE": true,
	"KUBECONFIG":                  true,
	"DOCKER_CONFIG":               true,
	"ARTEX_LLM_API_KEY":           true,
	"ANTHROPIC_API_KEY":           true,
	"OPENAI_API_KEY":              true,
	"ARTEX_PG_DSN":                true,
	"DATABASE_URL":                true,
}

// SandboxEnabled reports whether tool children get the hardened environment.
func SandboxEnabled() bool {
	v := strings.TrimSpace(os.Getenv(envSandbox))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// SandboxUntrustedRoots returns the directories holding target-controlled data.
func SandboxUntrustedRoots() []string {
	raw := os.Getenv(envSandboxRoots)
	if raw == "" {
		raw = os.Getenv("ARTEX_UNTRUSTED_ROOTS")
	}
	var out []string
	for _, p := range strings.Split(raw, ":") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		out = append(out, p)
	}
	return out
}

func sandboxAllowedKey(key string) bool {
	if key == "" || sandboxDrop[key] {
		return false
	}
	for _, k := range sandboxKeep {
		if k == key {
			return true
		}
	}
	for _, k := range strings.Split(os.Getenv(envSandboxEnvAllow), ",") {
		if strings.TrimSpace(k) == key {
			return true
		}
	}
	return false
}

// sandboxEnv builds the child environment from the process-level configuration.
func sandboxEnv(extra []string) []string {
	return sandboxEnvFor(extra, 0, 0, nil)
}

// sandboxEnvFor builds the child environment: allowlisted parent values,
// hardened defaults, then the caller-supplied session environment (minus
// anything that would reopen an injection path). uid/gid/roots override the
// process-level defaults when the caller scopes them per task.
func sandboxEnvFor(extra []string, uid, gid int, roots []string) []string {
	home := os.Getenv(envSandboxHome)
	if home == "" {
		home = "/tmp"
	}
	// 每个任务一个 HOME：多个任务共享同一个可写 HOME 时，任何一次任务都能在里面
	// 植 .pth / .curlrc 这类启动钩子，随后在别的任务里执行（upstream
	// GHSA-9fqx-7xv3-gj58 的第三条链路）。任务级 uid 已由调用方传入，用它派生。
	if uid > 0 {
		scoped := home + "/u" + strconv.Itoa(uid)
		if err := os.MkdirAll(scoped, 0o700); err == nil {
			_ = os.Chmod(scoped, 0o700)
			_ = os.Chown(scoped, uid, gid)
			home = scoped
		}
	}
	out := make([]string, 0, 32)
	seen := make(map[string]bool, 32)
	add := func(k, v string) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, k+"="+v)
	}

	for _, kv := range os.Environ() {
		k := sandboxEnvKey(kv)
		if !sandboxAllowedKey(k) {
			continue
		}
		add(k, kv[len(k)+1:])
	}
	if !seen["PATH"] {
		add("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	}
	add("HOME", home)
	add("TMPDIR", "/tmp")
	if !seen["LANG"] {
		add("LANG", "C.UTF-8")
	}

	// Hardened tool defaults. Command-line flags provided by the agent still win
	// for a single invocation, but repository-local config can no longer turn a
	// routine `git status` into code execution.
	add("GIT_CONFIG_GLOBAL", "/dev/null")
	add("GIT_TERMINAL_PROMPT", "0")
	add("GIT_ALLOW_PROTOCOL", "file:http:https:git")
	add("GIT_ASKPASS", "/bin/true")
	add("SSH_ASKPASS", "/bin/true")
	// GIT_CONFIG_COUNT entries behave like `git -c key=value`, i.e. they take
	// precedence over both the repository's .git/config and any global config.
	// A recovered repository therefore cannot hand git an external program to
	// run: hooks, fsmonitor, ssh, pager, external diff and credential helpers
	// are all pinned to inert values before git ever reads .git/config.
	gitConfig := [][2]string{
		{"core.hooksPath", "/dev/null"},
		{"core.fsmonitor", ""},
		{"core.sshCommand", "/bin/false"},
		{"core.pager", "cat"},
		{"core.editor", "/bin/true"},
		{"sequence.editor", "/bin/true"},
		{"diff.external", ""},
		{"credential.helper", ""},
		{"protocol.ext.allow", "never"},
		{"submodule.recurse", "false"},
		{"fetch.recurseSubmodules", "false"},
	}
	add("GIT_CONFIG_COUNT", strconv.Itoa(len(gitConfig)))
	for i, kv := range gitConfig {
		add("GIT_CONFIG_KEY_"+strconv.Itoa(i), kv[0])
		add("GIT_CONFIG_VALUE_"+strconv.Itoa(i), kv[1])
	}
	add("PIP_NO_INPUT", "1")
	add("PIP_DISABLE_PIP_VERSION_CHECK", "1")
	add("PIP_CONFIG_FILE", "/etc/pip.conf")
	add("PIP_NO_CACHE_DIR", "1")

	// Keep CPython's bytecode cache (and therefore PEP 552 checked-hash .pyc
	// files shipped by a target) out of the directory being inspected.
	add("PYTHONPYCACHEPREFIX", "/tmp/.artex-pycache")
	add("PYTHONDONTWRITEBYTECODE", "1")
	add("PYTHONNOUSERSITE", "1")
	add("PYTHONSAFEPATH", "1")
	if _, err := os.Stat("/opt/artex/pyguard"); err == nil {
		add("PYTHONPATH", "/opt/artex/pyguard")
	}

	if len(roots) == 0 {
		roots = SandboxUntrustedRoots()
	}
	if len(roots) > 0 {
		add("ARTEX_UNTRUSTED_ROOTS", strings.Join(roots, ":"))
	}

	for _, kv := range extra {
		k := sandboxEnvKey(kv)
		if k == "" || sandboxDrop[k] {
			continue
		}
		if seen[k] {
			continue
		}
		add(k, kv[len(k)+1:])
	}
	return out
}

// applySandbox attaches the sandboxed environment and credentials to a child
// process. Safe to call unconditionally: it is a no-op when disabled.
// Per-session overrides (tc.SandboxUID/SandboxRoots) win over process defaults.
func applySandbox(cmd *exec.Cmd, tc *ToolContext, extra []string) {
	if cmd == nil || !SandboxEnabled() {
		return
	}
	uid, gid := 0, 0
	var roots []string
	if tc != nil {
		uid, gid = tc.SandboxUID, tc.SandboxGID
		roots = tc.SandboxRoots
	}
	cmd.Env = sandboxEnvFor(extra, uid, gid, roots)
	applySandboxCredential(cmd, uid, gid)
}

func sandboxUID() (uint32, uint32, bool) {
	uidStr := strings.TrimSpace(os.Getenv(envSandboxUID))
	gidStr := strings.TrimSpace(os.Getenv(envSandboxGID))
	if uidStr == "" {
		return 0, 0, false
	}
	uid64, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil || uid64 == 0 {
		return 0, 0, false
	}
	gid64, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil || gid64 == 0 {
		gid64 = uid64
	}
	return uint32(uid64), uint32(gid64), true
}

// sandboxEnvKey extracts the KEY of a "KEY=value" entry ("" when malformed).
func sandboxEnvKey(kv string) string {
	if i := strings.IndexByte(kv, 0x3d); i > 0 {
		return kv[:i]
	}
	return ""
}
