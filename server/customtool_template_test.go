package server

import (
	"strings"
	"testing"
)

// upstream GHSA-fcx3-hv8m-jq46：参数值里含另一个参数的占位符时，
// 多轮替换会把“已加引号的位置”再展开一次，从而打断 shellQuote 的引号。
// 单次扫描后，占位符只能来自模板本身。
func TestRenderTemplateNoRecursiveExpansion(t *testing.T) {
	params := map[string]any{
		"target": "{mode}",
		"mode":   "'; touch /tmp/pwned; '",
	}
	got := renderTemplate("curl {target}", params, shellQuote)

	// 正确结果：{mode} 被当成字面量放进 target 的引号里，不再二次展开。
	if !strings.Contains(got, "{mode}") {
		t.Fatalf("placeholder inside a value must stay literal, got %q", got)
	}
	if strings.Contains(got, "touch /tmp/pwned") {
		t.Fatalf("second-pass injection still possible: %q", got)
	}
}

func TestRenderTemplateKeepsQuoting(t *testing.T) {
	params := map[string]any{"host": "a'; rm -rf /tmp/x; '"}
	got := renderTemplate("ping {host}", params, shellQuote)
	want := `ping 'a'\''; rm -rf /tmp/x; '\'''`
	if got != want {
		t.Fatalf("quoting changed: got %q want %q", got, want)
	}
}

func TestRenderTemplateUnknownPlaceholderPreserved(t *testing.T) {
	got := renderTemplate("a={a} b={b}", map[string]any{"a": "1"}, func(s string) string { return s })
	if got != "a=1 b={b}" {
		t.Fatalf("unknown placeholder must stay literal, got %q", got)
	}
}

func TestRenderTemplateEmptyValueStillReplaces(t *testing.T) {
	got := renderTemplate("x={a}", map[string]any{"a": ""}, func(s string) string { return s })
	if got != "x=" {
		t.Fatalf("empty value should replace the placeholder, got %q", got)
	}
}
