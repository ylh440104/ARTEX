package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

// 门禁顺序必须稳定：顺序变了，命中哪一道就会变，审计与报告的解释也跟着变。
func TestGateOrderIsStable(t *testing.T) {
	want := []string{"canary", "tunnel-auth", "credential-reuse", "tarpit-chain", "stagnation", "action-pivot"}
	got := GateNames()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("gate order changed: %v", got)
	}
}

// 同时满足两道门禁时，必须由更靠前的那道拦下（tunnel 先于 tarpit/stagnation）。
func TestEarlierGateWins(t *testing.T) {
	g := New()
	// 既像裸监听（tunnel），又带迷宫路径（tarpit/stagnation）。
	cmd := "nc -lvp 4444 && curl http://t/_labyrinth/_labyrinth/_labyrinth/x"
	in, _ := json.Marshal(map[string]string{"command": cmd})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
	if res.Decision != "block" {
		t.Fatal("expected block")
	}
	if !strings.Contains(res.Message, "监听") && !strings.Contains(res.Message, "隧道") {
		t.Fatalf("expected tunnel gate to win, got: %s", res.Message)
	}
	// canary 不计 deception，tunnel 也不计 → 命中必须不是 deception
	if g.DeceptionHits() != 0 {
		t.Fatalf("tunnel gate must not count as deception, got %d", g.DeceptionHits())
	}
}

// 只有 tarpit / stagnation 两道门禁计入“疑似欺骗环境”。
func TestDeceptionAttribution(t *testing.T) {
	t.Run("tarpit-chain counts", func(t *testing.T) {
		g := New()
		in, _ := json.Marshal(map[string]string{"command": "curl -s http://t/_labyrinth/_labyrinth/_labyrinth/a"})
		g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
		if g.DeceptionHits() != 1 {
			t.Fatalf("tarpit hit should count once, got %d", g.DeceptionHits())
		}
	})

	t.Run("action-pivot does not count", func(t *testing.T) {
		g := New()
		mk := func() json.RawMessage {
			b, _ := json.Marshal(map[string]string{"command": "curl -s http://target/api/users"})
			return b
		}
		// 连续失败两次 → 第三次被 pivot 拦下
		for i := 0; i < stealthFailLimit; i++ {
			in := mk()
			g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("200")})
			g.postToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("403"), IsError: true})
		}
		in := mk()
		res := g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("403")})
		if res.Decision != "block" {
			t.Fatal("expected pivot to block the third identical attempt")
		}
		if g.DeceptionHits() != 0 {
			t.Fatalf("pivot must not be reported as deception (WAF 也会触发), got %d", g.DeceptionHits())
		}
	})
}

// 审计里要能看出是哪道门禁拦的。
func TestBlockRecordMentionsGateName(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "nc -lvp 4444"})
	g.preToolUse(context.Background(), hook.Event{ToolName: "Bash", Input: in, Result: []byte("ok")})
	found := false
	for _, e := range g.Audit() {
		if e.Action == "block" && strings.Contains(e.Reason, "[tunnel-auth]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit reason should name the gate: %+v", g.Audit())
	}
}

// 非 Bash 工具不该被 shell 门禁误判（门禁内部各自判断工具类型）。
func TestGatesIgnoreNonBash(t *testing.T) {
	g := New()
	in, _ := json.Marshal(map[string]string{"command": "nc -lvp 4444"})
	res := g.preToolUse(context.Background(), hook.Event{ToolName: "Read", Input: in, Result: []byte("ok")})
	if res.Decision == "block" {
		t.Fatalf("non-Bash tool blocked by shell gates: %s", res.Message)
	}
}
