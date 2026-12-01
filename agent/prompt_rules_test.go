package agent

import (
	"strings"
	"testing"

	"github.com/ylh440104/ARTEX/scope"
)

// Both roles must carry the concurrency/uncertainty rules: the planner is the one
// that decides "direction closed", and the worker is the one that runs the probe.
func TestRaceRulesPresentInBothPrompts(t *testing.T) {
	planner := plannerSystem("拿 shell", "/tmp/data", "/tmp/data/tasks/1")
	if !strings.Contains(planner, "单次顺序探测不能证明") || !strings.Contains(planner, "范围不随重试") {
		t.Fatal("planner prompt lost the race/uncertainty rules")
	}
	worker := workerSystem("127.0.0.1:8788", "", "/tmp/data", "/tmp/data/tasks/1/i1")
	if !strings.Contains(worker, "单次顺序探测不能证明") {
		t.Fatal("worker prompt lost the race rules")
	}
}

// A task without a resolvable scope must not fall back to "no restriction".
func TestTaskAllowHostsFailsClosed(t *testing.T) {
	hosts := taskAllowHosts(nil, 7)
	if len(hosts) != 1 || hosts[0] != scope.DenyAll {
		t.Fatalf("expected the deny-all sentinel, got %v", hosts)
	}
	if scope.Match("anything.example.com", hosts) {
		t.Fatal("the deny-all sentinel must not match a real host")
	}
}
