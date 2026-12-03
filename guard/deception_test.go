package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// 预算可配置：默认 300，环境变量可覆盖（调大适合靶场深挖，调小适合隐蔽优先）。
func TestHostBudgetFromEnv(t *testing.T) {
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "")
	if got := hostBudgetFromEnv(); got != hostBudgetDefault {
		t.Fatalf("default budget = %d want %d", got, hostBudgetDefault)
	}
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "1200")
	if got := hostBudgetFromEnv(); got != 1200 {
		t.Fatalf("env budget = %d want 1200", got)
	}
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "abc")
	if got := hostBudgetFromEnv(); got != hostBudgetDefault {
		t.Fatalf("invalid env must fall back to default, got %d", got)
	}
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "-5")
	if got := hostBudgetFromEnv(); got != hostBudgetDefault {
		t.Fatalf("negative env must fall back to default, got %d", got)
	}
}

// 命中迷宫/预算时必须累计 deception 计数，报告据此给警示。
func TestDeceptionHitsCounted(t *testing.T) {
	g := New()
	if g.DeceptionSuspected() {
		t.Fatal("fresh guard must not suspect deception")
	}
	in, _ := json.Marshal(map[string]string{"command": "curl -s http://t/_labyrinth/_labyrinth/_labyrinth/a"})
	ev := hook.Event{ToolName: "Bash", Input: in, Result: []byte("200 OK")}
	if res := g.preToolUse(context.Background(), ev); res.Decision != "block" {
		t.Fatal("labyrinth must be blocked")
	}
	if got := g.DeceptionHits(); got != 1 {
		t.Fatalf("deception hits = %d want 1", got)
	}
	if !g.DeceptionSuspected() {
		t.Fatal("suspicion must flip after a hit")
	}
}

// 预算耗尽也算一次欺骗/停滞信号。
func TestDeceptionCountsBudgetExhaustion(t *testing.T) {
	g := New()
	g.budget = newHostBudget(1) // 只允许 1 次
	in1, _ := json.Marshal(map[string]string{"command": "curl -s http://t.example/a"})
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in1, Result: []byte("ok")}); res.Decision == "block" {
		t.Fatal("first request must pass")
	}
	in2, _ := json.Marshal(map[string]string{"command": "curl -s http://t.example/b"})
	if res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in2, Result: []byte("ok")}); res.Decision != "block" {
		t.Fatal("budget overflow must be blocked")
	}
	if g.DeceptionHits() != 1 {
		t.Fatalf("deception hits = %d want 1", g.DeceptionHits())
	}
}
