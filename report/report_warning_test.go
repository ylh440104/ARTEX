package report

import (
	"strings"
	"testing"
	"time"
)

func baseInput() Input {
	return Input{
		Title:       "示例任务",
		Goal:        "验证登录接口",
		GeneratedAt: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
		AssetCounts: map[string]int{"subdomain": 2},
	}
}

// 没有欺骗命中时，报告不出现警示段（不能给正常任务加噪音）。
func TestMarkdownNoWarningByDefault(t *testing.T) {
	md := Markdown(baseInput())
	if strings.Contains(md, "疑似欺骗环境") {
		t.Fatalf("unexpected warning in clean report:\n%s", md)
	}
}

// 有命中时，警示段必须出现且说明该复核什么。
func TestMarkdownWarnsOnDeception(t *testing.T) {
	in := baseInput()
	in.DeceptionHits = 3
	md := Markdown(in)
	if !strings.Contains(md, "疑似欺骗环境") {
		t.Fatalf("warning missing:\n%s", md)
	}
	if !strings.Contains(md, "3 次") {
		t.Fatalf("hit count missing:\n%s", md)
	}
	if !strings.Contains(md, "诱饵") {
		t.Fatalf("warning should explain bait risk:\n%s", md)
	}
}
