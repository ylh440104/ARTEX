//go:build linux

package tool

import (
	"os/exec"
	"syscall"
)

// applySandboxCredential drops the child to an unprivileged uid/gid that is
// unrelated to the agent process. uid/gid come from the per-session override
// when set, otherwise from the process-level AGENT_SANDBOX_UID/GID.
//
// The agent keeps whatever privilege it needs to run the container; the code it
// executes on behalf of a target never shares that privilege, and therefore
// cannot read the operator's secrets through /proc or the filesystem.
func applySandboxCredential(cmd *exec.Cmd, uid, gid int) {
	if uid == 0 {
		envUID, envGID, ok := sandboxUID()
		if !ok {
			return
		}
		uid, gid = int(envUID), int(envGID)
	}
	if gid == 0 {
		gid = uid
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), NoSetGroups: true}
}
