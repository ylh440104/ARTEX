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
