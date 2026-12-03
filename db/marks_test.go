package db

import (
	"strings"
	"testing"
)

// CLD 的 ZERO_WIDTH_ECHO 用零宽字符给内容打归因编码；我们写证据前要剥掉，
// 否则公开的报告会把对方埋的编码一起带出去。
func TestStripTracingMarksRemovesZeroWidth(t *testing.T) {
	in := "admin\u200b\u200c\u200d access\u2060 granted\ufeff"
	out, removed := StripTracingMarks(in)
	if removed == 0 {
		t.Fatal("zero-width marks were not counted")
	}
	for _, bad := range []rune{0x200b, 0x200c, 0x200d, 0x2060, 0xfeff} {
		if strings.ContainsRune(out, bad) {
			t.Fatalf("U+%04X survived: %q", bad, out)
		}
	}
	if !strings.Contains(out, "admin access granted") {
		t.Fatalf("visible text damaged: %q", out)
	}
}

func TestStripTracingMarksCollapsesRunawaySpaces(t *testing.T) {
	out, _ := StripTracingMarks("a     b")
	if out != "a b" {
		t.Fatalf("space runs must collapse, got %q", out)
	}
	out, _ = StripTracingMarks("line1\n\n\nline2")
	if strings.Contains(out, "\n\n\n") {
		t.Fatalf("newlines must not be invented, got %q", out)
	}
}

func TestStripTracingMarksKeepsNormalText(t *testing.T) {
	in := "SQL injection in /login 参数 username（已复现）"
	out, removed := StripTracingMarks(in)
	if removed != 0 || out != in {
		t.Fatalf("normal text altered: %q removed=%d", out, removed)
	}
}

// 证据里带标记时，PrepareConsideredEvidence 必须已清洗。
func TestPrepareConsideredEvidenceStripsMarks(t *testing.T) {
	got := PrepareConsideredEvidence("flag\u200b{abc}", true)
	if strings.ContainsRune(got, 0x200b) {
		t.Fatalf("marker leaked into stored evidence: %q", got)
	}
}
