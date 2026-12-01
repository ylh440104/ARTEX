//go:build !linux

package tool

import "os/exec"

// applySandboxCredential is a no-op outside Linux. Environment sanitation and
// the interpreter/tool guards still apply; only the uid drop is Linux-specific.
func applySandboxCredential(cmd *exec.Cmd, uid, gid int) {}
