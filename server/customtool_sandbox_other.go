//go:build !linux

package server

import "os/exec"

// customToolIdentity is a no-op off Linux: there is no portable "run as another
// user" here, so custom tools keep the server's identity. The environment is
// still replaced by the caller.
func customToolIdentity(uid, gid int) (int, int) { return uid, gid }

func applyCustomToolSandbox(cmd *exec.Cmd, uid, gid int, sessionEnv []string) {
	cmd.Env = customToolEnv(sessionEnv)
}
