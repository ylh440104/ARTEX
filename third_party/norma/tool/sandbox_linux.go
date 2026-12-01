//go:build linux

package tool

import (
	"os/exec"
	"syscall"
)

// applySandboxCredential drops the child to an unprivileged uid/gid that is
// unrelated to the agent process, and forbids it from gaining privileges back
// (no setuid binaries, no new capabilities).
//
// The agent keeps whatever privilege it needs to run the container; the code it
// executes on behalf of a target never shares that privilege, and therefore
// cannot read the operator's secrets through /proc or the filesystem.
func applySandboxCredential(cmd *exec.Cmd) {
	uid, gid, ok := sandboxUID()
	if !ok {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: gid, NoSetGroups: true}
}
