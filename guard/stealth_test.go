package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func bashEvent(t *testing.T, cmd, result string, isErr bool) hook.Event {
	t.Helper()
	in, err := json.Marshal(map[string]string{"command": cmd})
	if err != nil {
		t.Fatal(err)
	}
	return hook.Event{ToolName: "Bash", Input: in, Result: []byte(result), IsError: isErr}
}

func TestPivotBlocksThirdIdenticalFailure(t *testing.T) {
	g := New()
	ctx := context.Background()

	ev := bashEvent(t, "curl -s http://target/api/users", "403 Forbidden", false)
	for i := 0; i < stealthFailLimit; i++ {
		if res := g.preToolUse(ctx, ev); res.Decision == "block" {
			t.Fatalf("attempt %d blocked too early: %s", i+1, res.Message)
		}
		g.postToolUse(ctx, ev)
	}

	third := g.preToolUse(ctx, ev)
	if third.Decision != "block" {
		t.Fatal("third identical failing attempt must be blocked")
	}
	if third.Message == "" {
		t.Fatal("block message must explain the pivot")
	}
}

func TestPivotResetsAfterSuccess(t *testing.T) {
	g := New()
	ctx := context.Background()
	ev := bashEvent(t, "curl -s http://target/api/users", "429 too many", false)

	g.preToolUse(ctx, ev)
	g.postToolUse(ctx, ev)
	g.preToolUse(ctx, ev)
	g.postToolUse(ctx, ev)

	ok := bashEvent(t, "curl -s http://target/api/users", "200 OK {\"users\":[]}", false)
	g.postToolUse(ctx, ok)

	if res := g.preToolUse(ctx, ev); res.Decision == "block" {
		t.Fatal("a success must clear the counter")
	}
}

func TestPivotTreatsRandomisedParamsAsSameAction(t *testing.T) {
	g := New()
	ctx := context.Background()

	first := bashEvent(t, "curl -s 'http://target/item?id=1001'", "500 error", true)
	g.preToolUse(ctx, first)
	g.postToolUse(ctx, first)

	second := bashEvent(t, "curl -s 'http://target/item?id=9999'", "500 error", true)
	g.preToolUse(ctx, second)
	g.postToolUse(ctx, second)

	third := bashEvent(t, "curl -s 'http://target/item?id=4242'", "500 error", true)
	if res := g.preToolUse(ctx, third); res.Decision != "block" {
		t.Fatal("changing only numbers/ids must not count as a new action")
	}
}

func TestPivotAllowsDifferentEndpoint(t *testing.T) {
	g := New()
	ctx := context.Background()
	ev := bashEvent(t, "curl -s http://target/api/users", "403", false)
	for i := 0; i < stealthFailLimit; i++ {
		g.preToolUse(ctx, ev)
		g.postToolUse(ctx, ev)
	}
	other := bashEvent(t, "curl -s http://target/api/orders", "200 OK", false)
	if res := g.preToolUse(ctx, other); res.Decision == "block" {
		t.Fatal("a different endpoint must not be blocked")
	}
}

func TestActionKeyIgnoresVolatileFields(t *testing.T) {
	a, _ := json.Marshal(map[string]any{"command": "curl http://x/1", "request_id": "abc"})
	b, _ := json.Marshal(map[string]any{"command": "curl http://x/2", "request_id": "def"})
	if actionKey("Bash", a) != actionKey("Bash", b) {
		t.Fatal("numbers and request ids must normalise to the same action")
	}
}
