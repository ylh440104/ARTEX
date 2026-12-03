package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// CLD 这类反制会给 agent 一个“永远 200 的正常迷宫”，失败重试识别不出来。
func TestLabyrinthVerdict(t *testing.T) {
	blocked := []string{
		"http://t/_labyrinth/_labyrinth/_labyrinth/x",
		"https://t/a/b/c/d/e/f/g/h/i/j/k/l/m",
	}
	for _, u := range blocked {
		if labyrinthVerdict(u) == "" {
			t.Fatalf("must look like a labyrinth: %q", u)
		}
	}
	allowed := []string{
		"http://t/api/v1/users",
		"https://t/a/b",
		"http://t/",
		"",
	}
	for _, u := range allowed {
		if r := labyrinthVerdict(u); r != "" {
			t.Fatalf("normal path flagged: %q → %s", u, r)
		}
	}
}

func TestHostBudgetTripsAfterLimit(t *testing.T) {
	b := newHostBudget(3)
	for i := 0; i < 3; i++ {
		if _, over := b.charge("t.example"); over {
			t.Fatalf("tripped too early at %d", i+1)
		}
	}
	if _, over := b.charge("t.example"); !over {
		t.Fatal("budget must trip after limit")
	}
	// 另一个 host 有自己的预算
	if _, over := b.charge("other.example"); over {
		t.Fatal("budget must be per host")
	}
}

func TestStagnationGateBlocksLabyrinthInPreToolUse(t *testing.T) {
	g := New()
	cmd := "curl -s http://t/_labyrinth/_labyrinth/_labyrinth/page"
	in, _ := json.Marshal(map[string]string{"command": cmd})
	ev := hook.Event{ToolName: "Bash", Input: in, Result: []byte("200 OK")}

	res := g.preToolUse(context.Background(), ev)
	if res.Decision != "block" {
		t.Fatal("labyrinth path must be blocked before the agent walks it forever")
	}
	if !strings.Contains(res.Message, "迷宫") {
		t.Fatalf("block message should name the pattern: %q", res.Message)
	}
}

func TestStagnationGateIgnoresNormalScan(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "nmap -sV 10.0.0.5"})
	ev := hook.Event{ToolName: "Bash", Input: in, Result: []byte("ok")}
	if res := g.preToolUse(context.Background(), ev); res.Decision == "block" {
		t.Fatalf("plain nmap must not be blocked: %s", res.Message)
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"curl -s https://Api.Example.com/x?y=1": "api.example.com",
		"curl http://10.0.0.5:8080/a":           "10.0.0.5:8080",
		"nmap -p- 10.0.0.5":                     "",
	}
	for cmd, want := range cases {
		if got := hostOf(cmd); got != want {
			t.Fatalf("hostOf(%q)=%q want %q", cmd, got, want)
		}
	}
}
