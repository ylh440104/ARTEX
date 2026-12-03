package intercept

import "testing"

// upstream GHSA-3gwj-65c8-f7f3：规则加载失败时旧实现返回“未命中”，
// 所有调用被放行。门禁必须 fail-closed。
func TestMatchFailsClosedWhenRulesUnavailable(t *testing.T) {
	// db=nil：loadLocked 必然失败，等价于读取规则出错。
	ic := New(nil)
	dec, matched := ic.Match("Bash", []byte(`{"command":"echo hi"}`))
	if !matched {
		t.Fatal("rule-load failure must be treated as a match (fail-closed), not as no-match")
	}
	if dec.Action != "deny" {
		t.Fatalf("expected deny, got %q", dec.Action)
	}
	if dec.Message == "" {
		t.Fatal("deny decision must carry an explanation")
	}
}

// 读不到白名单时不能把工具当成“未启用拦截”，否则规则形同虚设。
func TestIsToolEnabledFailsClosedOnLoadError(t *testing.T) {
	ic := New(nil)
	if !ic.IsToolEnabled("Bash") {
		t.Fatal("unknown enablement must default to gated")
	}
}

// 这两个工具默认必须进门控，否则 MCP/延迟工具与 Monitor 完全绕过规则。
func TestDefaultGatedToolsIncludeDeferredAndMonitor(t *testing.T) {
	want := map[string]bool{"ExecuteExtraTool": false, "Monitor": false}
	for _, name := range defaultEnabledTools {
		if _, ok := want[name]; ok {
			want[name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("%s must be gated by default", name)
		}
	}
}
