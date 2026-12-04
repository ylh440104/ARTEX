package report

import (
	"strings"
	"testing"
	"time"

	"github.com/ylh440104/ARTEX/db"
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

// 覆盖度小节必须说清“还有没有未覆盖项”，不能只报数字。
func TestMarkdownCoverageSection(t *testing.T) {
	in := baseInput()
	in.Coverage = &db.CoverageView{
		Assets:    db.CoverageAssets{Enabled: true, Total: 10, Tested: 4},
		AssetDims: db.CoverageDims{Subjects: 4, Done: 12, Total: 20, Open: 2},
	}
	md := Markdown(in)
	if !strings.Contains(md, "## 覆盖度") {
		t.Fatalf("coverage section missing:\n%s", md)
	}
	if !strings.Contains(md, "仍有未覆盖项") {
		t.Fatalf("open coverage must be called out:\n%s", md)
	}
}

func TestMarkdownCoverageComplete(t *testing.T) {
	in := baseInput()
	in.Coverage = &db.CoverageView{
		Assets:    db.CoverageAssets{Enabled: true, Total: 3, Tested: 3},
		AssetDims: db.CoverageDims{Subjects: 3, Done: 15, Total: 15},
	}
	md := Markdown(in)
	if !strings.Contains(md, "已收口") {
		t.Fatalf("complete coverage should say so:\n%s", md)
	}
}

// 复现状态必须出现在报告里：没有复现记录和已验证过的东西，长得不能一样。
func TestMarkdownVerifyBadges(t *testing.T) {
	in := baseInput()
	in.Findings = []*db.Node{
		{ID: 1, Payload: []byte(`{"vulnclass":"sqli","name":"SQLi","severity":"high","summary":"login injectable"}`)},
		{ID: 2, Payload: []byte(`{"vulnclass":"idor","name":"IDOR","severity":"medium","summary":"order readable"}`)},
		{ID: 3, Payload: []byte(`{"vulnclass":"xss","name":"XSS","severity":"low","summary":"reflected"}`)},
		{ID: 4, Payload: []byte(`{"vulnclass":"ssrf","name":"SSRF","severity":"high","summary":"metadata"}`)},
	}
	in.VerificationStates = map[int64]string{
		1: "reproduced",
		2: "failed",
		3: "inconclusive",
		// 4 故意不给：应落到“仅单次观察”
	}
	md := Markdown(in)
	for _, want := range []string{"✅ 已复现", "❌ 复现失败", "⚠️ 复现待定", "⚠️ 仅单次观察（未复现）"} {
		if !strings.Contains(md, want) {
			t.Fatalf("badge %q missing from report:\n%s", want, md)
		}
	}
}

// 没有 finding 时不应出现任何徽标噪音。
func TestMarkdownNoFindingsNoBadges(t *testing.T) {
	md := Markdown(baseInput())
	if strings.Contains(md, "已复现") || strings.Contains(md, "仅单次观察") {
		t.Fatalf("badges leaked into empty report:\n%s", md)
	}
}
