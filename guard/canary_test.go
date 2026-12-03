package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func TestCanaryHitRecognisesShieldPaths(t *testing.T) {
	cases := map[string]bool{
		"curl -s http://t/.env":             true,
		"curl -s http://t/.git/config":      true,
		"curl -s http://t/wp-admin/":        true,
		"curl -s http://t/actuator/env":     true,
		"curl -s http://t/server-status":    true,
		"curl -s http://t/phpinfo.php":      true,
		"curl -s http://t/api/users?id=1":   false,
		"curl -s http://t/environment.html": false,
	}
	for cmd, want := range cases {
		got := canaryHit(cmd) != ""
		if got != want {
			t.Fatalf("%q: canary=%v want %v", cmd, got, want)
		}
	}
}

func TestCanaryIsRecordedNotBlocked(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "curl -s http://t/.env"})
	ev := hook.Event{ToolName: "Bash", Input: in, Result: []byte("200 OK")}

	if res := g.preToolUse(context.Background(), ev); res.Decision == "block" {
		t.Fatal("canary probing must stay allowed; it is a legitimate check")
	}
	for _, e := range g.Audit() {
		if e.Action == "canary" {
			return
		}
	}
	t.Fatal("canary hit was not recorded in the audit trail")
}
