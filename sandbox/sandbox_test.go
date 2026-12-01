package sandbox

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUIDForTaskIsStableAndScoped(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	t.Setenv("ARTEX_PER_TASK_UID", "1")

	a, _ := UIDForTask(28)
	b, _ := UIDForTask(28)
	c, _ := UIDForTask(70)

	if a != b {
		t.Fatalf("uid for the same task changed: %d != %d", a, b)
	}
	if a == c {
		t.Fatalf("two tasks share uid %d", a)
	}
	for _, uid := range []int{a, c} {
		if uid < uidBase || uid >= uidBase+uidSpan {
			t.Fatalf("uid %d outside the sandbox range", uid)
		}
	}
}

func TestUIDForTaskFallsBackToDeploymentIdentity(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	t.Setenv("ARTEX_PER_TASK_UID", "0")
	t.Setenv("AGENT_SANDBOX_UID", "10001")
	t.Setenv("AGENT_SANDBOX_GID", "10001")

	uid, gid := UIDForTask(28)
	if uid != 10001 || gid != 10001 {
		t.Fatalf("expected the deployment identity, got %d:%d", uid, gid)
	}
}

func TestEgressRulesEndWithDrop(t *testing.T) {
	rules := EgressRules(20028, []string{"203.0.113.10", "198.51.100.0/24"})
	if len(rules) < 5 {
		t.Fatalf("expected at least 5 rules, got %d", len(rules))
	}

	last := strings.Join(rules[len(rules)-1].Args, " ")
	if !strings.HasSuffix(last, "-j DROP") {
		t.Fatalf("last rule is not a catch-all drop: %s", last)
	}
	if !strings.Contains(last, "--uid-owner 20028") {
		t.Fatalf("drop rule is not scoped to the task uid: %s", last)
	}

	var sawAddr, sawCIDR, sawDNS, sawLoopback bool
	for _, r := range rules {
		line := strings.Join(r.Args, " ")
		switch {
		case strings.Contains(line, "-d 203.0.113.10"):
			sawAddr = true
		case strings.Contains(line, "-d 198.51.100.0/24"):
			sawCIDR = true
		case strings.Contains(line, "--dport 53"):
			sawDNS = true
		case strings.Contains(line, "-o lo"):
			sawLoopback = true
		}
	}
	if !sawAddr || !sawCIDR || !sawDNS || !sawLoopback {
		t.Fatalf("policy is missing a required allow: addr=%v cidr=%v dns=%v lo=%v", sawAddr, sawCIDR, sawDNS, sawLoopback)
	}
}

func TestEgressRulesIgnoreUnparsableScope(t *testing.T) {
	rules := EgressRules(20028, []string{"", "not-an-ip", "https://example.com"})
	for _, r := range rules {
		line := strings.Join(r.Args, " ")
		if strings.Contains(line, "-d ") {
			t.Fatalf("unparsable scope widened the policy: %s", line)
		}
	}
}

func TestTrapDetection(t *testing.T) {
	if !TrapDetected("out\n[artex-pyguard] blocked pickle.load(customers.pkl)\n") {
		t.Fatal("pyguard refusal not detected")
	}
	if TrapDetected("normal tool output") {
		t.Fatal("false positive on ordinary output")
	}
}

func TestPrepareTaskDirSkippedWhenDisabled(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "0")
	dir := filepath.Join(t.TempDir(), "tasks", "28")
	if err := PrepareTaskDir(dir, 20028, 20028); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := filepath.Glob(dir); err != nil {
		t.Fatal(err)
	}
}
