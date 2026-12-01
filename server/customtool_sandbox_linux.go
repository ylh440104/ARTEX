//go:build linux

package server

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// customToolIdentity returns the uid/gid that a custom tool must run as.
//
// Custom tools are created by the agent itself (create_custom_tool is a
// platform tool), which makes them the shortest path out of the per-task
// sandbox: a worker that a target talked into registering a tool would
// otherwise get root, the server's environment (PG DSN, LLM keys) and an
// unrestricted network. They therefore run as the same unprivileged identity as
// worker shells. ARTEX_CUSTOM_TOOL_ROOT=1 restores the old behaviour for
// operators who need a tool to install packages system-wide.
func customToolIdentity(uid, gid int) (int, int) {
	if strings.TrimSpace(os.Getenv("ARTEX_CUSTOM_TOOL_ROOT")) == "1" {
		return 0, 0
	}
	if uid > 0 {
		if gid <= 0 {
			gid = uid
		}
		return uid, gid
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_SANDBOX_UID")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			gid = n
			if g := strings.TrimSpace(os.Getenv("AGENT_SANDBOX_GID")); g != "" {
				if n2, err := strconv.Atoi(g); err == nil && n2 > 0 {
					gid = n2
				}
			}
			return n, gid
		}
	}
	return 10001, 10001
}

// customToolEnv builds the child environment: a short allowlist from the server
// process plus the session's proxy settings and the caller's TOOL_* params.
// Secrets never reach a custom tool.
func customToolEnv(sessionEnv []string) []string {
	keep := map[string]bool{
		"PATH": true, "LANG": true, "LANGUAGE": true, "LC_ALL": true, "LC_CTYPE": true,
		"TZ": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	}
	out := make([]string, 0, len(sessionEnv)+8)
	seen := make(map[string]bool, len(sessionEnv)+8)
	add := func(k, v string) {
		if k == "" || seen[k] {
			return
		}
		seen[k] = true
		out = append(out, k+"="+v)
	}
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 || !keep[kv[:i]] {
			continue
		}
		add(kv[:i], kv[i+1:])
	}
	if !seen["PATH"] {
		add("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin")
	}
	add("HOME", "/tmp")
	add("TMPDIR", "/tmp")
	for _, kv := range sessionEnv {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		k := kv[:i]
		// Session env is the recording proxy (proxy vars + CA path); keep just
		// those, never an arbitrary injector such as LD_PRELOAD or PYTHONPATH.
		switch k {
		case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
			"http_proxy", "https_proxy", "no_proxy", "all_proxy",
			"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE":
			add(k, kv[i+1:])
		}
	}
	return out
}

// applyCustomToolSandbox drops privileges and replaces the environment.
func applyCustomToolSandbox(cmd *exec.Cmd, uid, gid int, sessionEnv []string) {
	uid, gid = customToolIdentity(uid, gid)
	if uid <= 0 {
		return // explicit opt-out: keep the parent environment
	}
	cmd.Env = customToolEnv(sessionEnv)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}
}
