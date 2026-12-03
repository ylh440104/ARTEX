package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// AgentTarpit 用 SHA-256(path) 派生下一跳：层级浅、不重复、永远 200。
// 只能靠“路径段是不透明随机串”这个形态识别。
func TestIsOpaqueToken(t *testing.T) {
	opaque := []string{
		"a1b2c3d4e5f6a7b8",
		"9f86d081884c7d659a2feaa0c55ad015",
		"SGVsbG8gV29ybGQh",
		"AbCdEfGhIjKl",
	}
	for _, s := range opaque {
		if !isOpaqueToken(s) {
			t.Fatalf("%q should be opaque", s)
		}
	}
	normal := []string{
		"api", "login", "users", "administration",
		"v1", "static", "assets",
	}
	for _, s := range normal {
		if isOpaqueToken(s) {
			t.Fatalf("%q should not be opaque", s)
		}
	}
}

func TestPathIsOpaque(t *testing.T) {
	cases := map[string]bool{
		"http://t/9f86d081884c7d659a2feaa0c55ad015": true,
		"http://t/a1b2c3d4e5f6/next":                true,
		"http://t/api/users":                        false,
		"http://t/login":                            false,
		"http://t/":                                 false,
	}
	for u, want := range cases {
		if got := pathIsOpaque(u); got != want {
			t.Fatalf("pathIsOpaque(%q)=%v want %v", u, got, want)
		}
	}
}

// 连续不透明路径达到上限后必须阻断，否则 agent 会一直走到烧光上下文。
func TestTarpitChainBlocksAfterLimit(t *testing.T) {
	g := New()
	paths := []string{
		"9f86d081884c7d65", "2c26b46b68ffc68f", "fcde2b2edba56bf4",
		"a1b2c3d4e5f60718", "b1946ac92492d234", "c3ab8ff13720e8ad",
		"d4735e3a265e16ee", "e3b0c44298fc1c14", "f5a7924e621e84c9",
		"06c3d1b7a2f4e8d9", "1b6453892473a467", "2a97516c354b6884",
		"3d4e5f60718293a4", "4c2d1e0f9a8b7c6d", "5e6f708192a3b4c5",
		"6a7b8c9d0e1f2345", "7b8c9d0e1f234567", "8c9d0e1f23456789",
		"9d0e1f23456789ab", "0e1f23456789abcd",
	}
	for i, p := range paths {
		cmd := "curl -s http://t/" + p
		in, _ := json.Marshal(map[string]string{"command": cmd})
		res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
		if i < opaqueChainLimit && res.Decision == "block" {
			t.Fatalf("blocked too early at %d: %s", i+1, res.Message)
		}
		if i == opaqueChainLimit-1 {
			continue
		}
	}
	// 第 21 次（超过上限）必须被拦
	last := "curl -s http://t/1f23456789abcdef"
	in, _ := json.Marshal(map[string]string{"command": last})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
	if res.Decision != "block" {
		t.Fatal("opaque chain must be blocked once past the limit")
	}
	if g.DeceptionHits() == 0 {
		t.Fatal("hitting a tarpit must be recorded as deception")
	}
}

// 正常 API 路径必须能把计数清零，避免误伤长期任务。
func TestTarpitChainResetByNormalPath(t *testing.T) {
	g := New()
	for i := 0; i < 5; i++ {
		in, _ := json.Marshal(map[string]string{"command": "curl -s http://t/9f86d081884c7d65"})
		g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
	}
	normal, _ := json.Marshal(map[string]string{"command": "curl -s http://t/api/users"})
	g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: normal, Result: []byte("200")})

	// 计数已清零：再来一次不透明路径不应立即进入危险区
	in, _ := json.Marshal(map[string]string{"command": "curl -s http://t/2c26b46b68ffc68f"})
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")}); res.Decision == "block" {
		t.Fatalf("counter should have been reset: %s", res.Message)
	}
}
