package traffic

import (
	"os"
	"testing"
)

// The recording proxy dials as the server process, so a sandboxed worker that
// reaches it on loopback must not be able to turn it into an open tunnel.
func TestProxyTargetPolicy(t *testing.T) {
	os.Unsetenv("ARTEX_ALLOW_LOCAL_TARGETS")
	os.Unsetenv("ARTEX_NOTIFY_ALLOW_LOCAL")

	tr := &Traffic{}

	if err := tr.targetAllowed("169.254.169.254"); err == nil {
		t.Fatal("metadata address must be refused")
	}
	if err := tr.targetAllowed("127.0.0.1"); err == nil {
		t.Fatal("loopback must be refused")
	}
	if err := tr.targetAllowed("target.example.com"); err != nil {
		t.Fatalf("with no task running the proxy stays unrestricted: %v", err)
	}

	tr.SetScopeProvider(func() []string { return []string{"target.example.com", "198.51.100.0/24"} })
	if err := tr.targetAllowed("api.target.example.com"); err != nil {
		t.Fatalf("in-scope host refused: %v", err)
	}
	if err := tr.targetAllowed("198.51.100.9"); err != nil {
		t.Fatalf("in-scope address refused: %v", err)
	}
	if err := tr.targetAllowed("evil.example.net"); err == nil {
		t.Fatal("out-of-scope host must be refused while a task is running")
	}
	if err := tr.targetAllowed("203.0.113.10"); err == nil {
		t.Fatal("out-of-scope address must be refused while a task is running")
	}
}