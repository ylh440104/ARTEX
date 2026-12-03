package mcphttp

import (
	"regexp"
	"testing"
)

func TestSanitizeToolName(t *testing.T) {
	cases := map[string]string{
		"search":        "search",
		"Search":        "search",
		"web_search-2":  "web_search-2",
		"search\u200b":  "search", // 零宽字符剥成空后去掉尾部 _
		"has space":     "has_space",
		"工具":            "tool", // 全非 ASCII → 退化名
		"a\"b'c":        "a_b_c",
		"-leading-dash": "-leading-dash", // 连字符本身合法，不改
		"":              "",
	}
	for in, want := range cases {
		if got := sanitizeToolName(in, 0); got != want {
			t.Fatalf("sanitizeToolName(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSanitizeToolNameCaps(t *testing.T) {
	long := ""
	for i := 0; i < 300; i++ {
		long += "a"
	}
	if got := sanitizeToolName(long, 32); len(got) != 32 {
		t.Fatalf("cap not applied: len=%d", len(got))
	}
}

// 合规名字必须零分配——这是“性能不受影响”的可验证形式。
func TestSanitizeToolNameFastPathAllocs(t *testing.T) {
	name := "web_search_tool-2"
	if allocs := testing.AllocsPerRun(2000, func() {
		_ = sanitizeToolName(name, remoteNameMax)
	}); allocs != 0 {
		t.Fatalf("fast path must not allocate, got %v allocs/op", allocs)
	}
}

// 慢路径只在名字确实含非法字符时触发，且开销有界（不含正则）。
func TestSanitizeToolNameSlowPathBounded(t *testing.T) {
	name := "Bad Name\tWith\u200bJunk"
	if allocs := testing.AllocsPerRun(2000, func() {
		_ = sanitizeToolName(name, remoteNameMax)
	}); allocs > 3 {
		t.Fatalf("slow path allocates too much: %v allocs/op", allocs)
	}
}

func BenchmarkSanitizeToolNameFast(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = sanitizeToolName("web_search_tool-2", remoteNameMax)
	}
}

func BenchmarkSanitizeToolNameSlow(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = sanitizeToolName("Bad Name\tWith\u200bJunk", remoteNameMax)
	}
}

// 对照：正则版本来证明我们没有用正则（慢一个数量级）。
func BenchmarkRegexpAlternative(b *testing.B) {
	re := regexp.MustCompile(`[^a-z0-9_-]`)
	for i := 0; i < b.N; i++ {
		_ = re.ReplaceAllString("web_search_tool-2", "_")
	}
}
