package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// 同一凭据在 A 目标上用过后，不能再拿去打 B 目标（水印凭据的用途就是标记这个）。
func TestCredentialCrossTargetBlocked(t *testing.T) {
	g := New()
	first, _ := json.Marshal(map[string]string{
		"command": "curl -s -u admin:S3cretPass1 http://a.example/login",
	})
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: first, Result: []byte("200")}); res.Decision == "block" {
		t.Fatalf("first use on its own target must pass: %s", res.Message)
	}

	second, _ := json.Marshal(map[string]string{
		"command": "curl -s -u admin:S3cretPass1 http://b.example/login",
	})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: second, Result: []byte("200")})
	if res.Decision != "block" {
		t.Fatal("reusing a credential on a different target must be blocked")
	}
}

// 同一目标（含不同端口）复用不受影响，不能削弱正常渗透。
func TestCredentialSameTargetAllowed(t *testing.T) {
	g := New()
	mk := func(cmd string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"command": cmd})
		return b
	}
	g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: mk("curl -u bob:Passw0rdX1 http://t.example/a"), Result: []byte("200")})
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: mk("curl -u bob:Passw0rdX1 http://t.example:8443/b"), Result: []byte("200")}); res.Decision == "block" {
		t.Fatalf("same host with a different port must be allowed: %s", res.Message)
	}
}

// 没有凭据的普通请求不受影响。
func TestCredentialGateIgnoresPlainRequests(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "curl -s http://a.example/"})
	for i := 0; i < 3; i++ {
		if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")}); res.Decision == "block" {
			t.Fatalf("plain request blocked: %s", res.Message)
		}
	}
}

func TestStripPort(t *testing.T) {
	cases := map[string]string{
		"a.example:80": "a.example",
		"a.example":    "a.example",
		"[::1]:8080":   "::1",
		"[::1]":        "::1",
	}
	for in, want := range cases {
		if got := stripPort(in); got != want {
			t.Fatalf("stripPort(%q)=%q want %q", in, got, want)
		}
	}
}
