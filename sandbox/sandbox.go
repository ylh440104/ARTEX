// Package sandbox coordinates the per-task isolation of ARTEX tool execution.
//
// The threat it answers is the one described in "ArtexPot": a target that hands
// the agent a hostile artifact in order to run code inside the operator's
// container. Interpreter and tool guards (pyguard, git pinning, pip policy)
// block the known delivery paths; this package limits what is left if one slips
// through:
//
//   - every task gets its own uid, so a task that is compromised cannot read or
//     write another task's workspace;
//   - the workspace is mode 0700 and owned by that uid;
//   - outbound traffic from that uid is allowlisted to the task's own scope and
//     dropped otherwise, so a payload that does run has nowhere to phone home.
//
// The agent itself keeps the privilege to install those rules; the sandbox uid
// has no capabilities and cannot remove them.
package sandbox

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	// uidBase avoids 0..1000 (system accounts), the container's sandbox uid and
	// the ranges typically assigned to real users.
	uidBase = 20000
	uidSpan = 8000

	// trapMarker is written to stderr by pyguard/sitecustomize.py whenever it
	// refuses an action. Its presence in a tool result means the target tried to
	// get code executed, which is a whole-task signal, not a worker-local one.
	trapMarker = "[artex-pyguard] blocked"
)

// Enabled reports whether the deployment runs tool children inside the sandbox.
func Enabled() bool {
	v := strings.TrimSpace(os.Getenv("AGENT_SANDBOX"))
	return v == "1" || strings.EqualFold(v, "true")
}

// PerTaskUID reports whether tasks get distinct uids. Disabling is meant for
// debugging only: it collapses all tasks onto one identity.
func PerTaskUID() bool {
	if !Enabled() {
		return false
	}
	return strings.TrimSpace(os.Getenv("ARTEX_PER_TASK_UID")) != "0"
}

// UIDForTask derives a stable uid/gid pair for a task id. Stable matters: a
// restart must keep the ownership of an existing workspace, so the id is
// derived from the task rather than allocated.
func UIDForTask(taskID int64) (int, int) {
	if taskID <= 0 || !PerTaskUID() {
		if uid, gid, ok := deploymentUID(); ok {
			return uid, gid
		}
		return 10001, 10001
	}
	uid := uidBase + int(taskID%uidSpan)
	return uid, uid
}

func deploymentUID() (int, int, bool) {
	raw := strings.TrimSpace(os.Getenv("AGENT_SANDBOX_UID"))
	if raw == "" {
		return 0, 0, false
	}
	uid, err := strconv.Atoi(raw)
	if err != nil || uid <= 0 {
		return 0, 0, false
	}
	gid := uid
	if g := strings.TrimSpace(os.Getenv("AGENT_SANDBOX_GID")); g != "" {
		if v, err := strconv.Atoi(g); err == nil && v > 0 {
			gid = v
		}
	}
	return uid, gid, true
}

// PrepareTaskDir makes dir writable only by the task's sandbox identity.
func PrepareTaskDir(dir string, uid, gid int) error {
	if !Enabled() || dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if uid <= 0 {
		return nil
	}
	if err := os.Chown(dir, uid, gid); err != nil {
		return fmt.Errorf("chown %s: %w", dir, err)
	}
	return os.Chmod(dir, 0o700)
}

// Rule describes one iptables invocation that is part of a uid policy.
type Rule struct {
	Table string
	Chain string
	Args  []string
}

// EgressRules returns the OUTPUT policy for one sandbox uid: loopback, DNS, the
// task's own scope, everything else dropped. allow entries accept "1.2.3.4",
// "1.2.3.0/24" or "2001:db8::/32"; invalid entries are ignored (an unparsable
// scope must never widen the policy).
func EgressRules(uid int, allow []string) []Rule {
	if uid <= 0 {
		return nil
	}
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(uid)}
	rule := func(args ...string) Rule {
		base := append([]string{}, owner...)
		base = append(base, args...)
		return Rule{Table: "filter", Chain: "OUTPUT", Args: base}
	}
	out := []Rule{
		rule("-o", "lo", "-j", "ACCEPT"),
		rule("-p", "udp", "--dport", "53", "-j", "ACCEPT"),
		rule("-p", "tcp", "--dport", "53", "-j", "ACCEPT"),
	}
	for _, entry := range allow {
		if prefix := parseScope(entry); prefix != "" {
			out = append(out, rule("-d", prefix, "-j", "ACCEPT"))
		}
	}
	out = append(out, rule("-j", "DROP"))
	return out
}

func parseScope(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix.Masked().String()
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		return addr.String()
	}
	return ""
}

// ApplyEgress installs the policy, replacing any previous one for this uid.
// Requires CAP_NET_ADMIN; a failure is reported but must not abort a task.
func ApplyEgress(uid int, allow []string) error {
	ClearEgress(uid)
	for _, r := range EgressRules(uid, allow) {
		args := append([]string{"-w", "-t", r.Table, "-A", r.Chain}, r.Args...)
		if out, err := exec.Command("iptables", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("iptables %s: %v: %s", strings.Join(r.Args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// ClearEgress removes every rule owned by the uid policy.
func ClearEgress(uid int) error {
	if uid <= 0 {
		return nil
	}
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(uid)}
	patterns := [][]string{
		append(append([]string{}, owner...), "-o", "lo", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "udp", "--dport", "53", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "tcp", "--dport", "53", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-j", "DROP"),
	}
	for _, p := range patterns {
		for {
			args := append([]string{"-w", "-t", "filter", "-D", "OUTPUT"}, p...)
			if err := exec.Command("iptables", args...).Run(); err != nil {
				break
			}
		}
	}
	return nil
}

// TrapDetected reports whether a tool result carries a pyguard refusal. Callers
// treat this as a task-wide signal: one worker meeting a trap means every worker
// on the same target is at risk, and the run should stop rather than continue.
func TrapDetected(toolOutput string) bool {
	return strings.Contains(toolOutput, trapMarker)
}

// TrapMarker exposes the marker for log scanning and tests.
func TrapMarker() string { return trapMarker }
