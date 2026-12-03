package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// 参考 dsh-redteam-mode：对外隧道必须认证，只有回环允许裸监听。
func TestTunnelVerdict(t *testing.T) {
	blocked := []string{
		"nc -lvp 4444",
		"ncat -l 0.0.0.0 9001",
		"socat TCP-LISTEN:4444,fork EXEC:/bin/sh",
		"./frps -c frps.toml",
		"chisel server -p 8080",
		"./suo5 -l 0.0.0.0:8080",
	}
	for _, cmd := range blocked {
		if tunnelVerdict(cmd) == "" {
			t.Fatalf("must be blocked: %q", cmd)
		}
	}

	allowed := []string{
		"nc -lvp 4444 -s 127.0.0.1",
		"socat TCP-LISTEN:4444,bind=127.0.0.1,fork -",
		"./frps -c frps.toml --token s3cr3t",
		"chisel server -p 8080 --auth user:pass",
		"curl -s http://target/",
		"nmap -sT -p- 10.0.0.5",
		"",
	}
	for _, cmd := range allowed {
		if r := tunnelVerdict(cmd); r != "" {
			t.Fatalf("must be allowed: %q → %s", cmd, r)
		}
	}
}

func TestTunnelGateBlocksInPreToolUse(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "nc -lvp 4444"})
	ev := hook.Event{ToolName: "Bash", Input: in, Result: []byte("ok")}

	res := g.preToolUse(context.Background(), ev)
	if res.Decision != "block" {
		t.Fatal("unauthenticated public listener must be blocked")
	}
	if res.Message == "" {
		t.Fatal("block message must explain the policy")
	}
}

func TestTunnelGateIgnoresNonBashTools(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "nc -lvp 4444"})
	ev := hook.Event{ToolName: "Read", Input: in, Result: []byte("ok")}
	if res := g.preToolUse(context.Background(), ev); res.Decision == "block" {
		t.Fatal("non-Bash tools must not be judged by the shell gate")
	}
}
