package agent

import (
	"strings"
	"testing"
)

// The toolchain allowlist must never leak into the target scope by accident,
// and installing a tool must not require widening what may be attacked.
func TestToolingHostsIsSeparateFromScope(t *testing.T) {
	t.Setenv(ToolingHostsEnv, "203.0.113.50,198.51.100.0/24")

	got := ToolingHosts()
	if len(got) != 2 {
		t.Fatalf("expected two literal entries, got %v", got)
	}
	joined := strings.Join(got, " ")
	if !strings.Contains(joined, "203.0.113.50") || !strings.Contains(joined, "198.51.100.0/24") {
		t.Fatalf("missing entries: %v", got)
	}

	// A task with no scope still gets the tooling endpoints, but nothing else.
	allow := taskEgressAllowlist(nil, 42)
	joined = strings.Join(allow, " ")
	if !strings.Contains(joined, "203.0.113.50") {
		t.Fatalf("tooling endpoint missing from egress allowlist: %v", allow)
	}
	if strings.Contains(joined, "evil.example.com") {
		t.Fatalf("unexpected target in allowlist: %v", allow)
	}
}

func TestToolingHostsEmptyByDefault(t *testing.T) {
	t.Setenv(ToolingHostsEnv, "")
	if got := ToolingHosts(); len(got) != 0 {
		t.Fatalf("expected no tooling hosts, got %v", got)
	}
}
