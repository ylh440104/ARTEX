package db

import (
	"strings"
	"testing"
)

// 空集不是“全部覆盖”：什么都没做时不能判定为已完成。
func TestCoverageViewCompleteRequiresWork(t *testing.T) {
	var nilView *CoverageView
	if nilView.Complete() {
		t.Fatal("nil view must not be complete")
	}
	e := &CoverageView{Assets: CoverageAssets{Enabled: true}}
	if e.Complete() {
		t.Fatal("empty task must not be complete")
	}
}

// scope 未锚定 → 无法证明覆盖了哪些，必须视为未完成。
func TestCoverageViewCompleteNeedsAnchoredScope(t *testing.T) {
	v := &CoverageView{
		Assets:    CoverageAssets{Enabled: true, Total: 3, Tested: 3, Unanchored: true},
		AssetDims: CoverageDims{Subjects: 3, Done: 15, Total: 15},
	}
	if v.Complete() {
		t.Fatal("unanchored scope must not be complete")
	}
}

// 覆盖度开关关闭时不宣称收口（否则会给出一个假的“已完成”）。
func TestCoverageViewCompleteNeedsCoverageEnabled(t *testing.T) {
	v := &CoverageView{
		Assets: CoverageAssets{Enabled: false, Total: 3, Tested: 3},
	}
	if v.Complete() {
		t.Fatal("coverage disabled must not report complete")
	}
}

// 任一维度层还有 open 就不算收口。
func TestCoverageViewCompleteBlockedByOpenDims(t *testing.T) {
	base := func() *CoverageView {
		return &CoverageView{
			Assets:    CoverageAssets{Enabled: true, Total: 2, Tested: 2},
			AssetDims: CoverageDims{Subjects: 2, Done: 10, Total: 10},
			HostDims:  CoverageDims{Subjects: 1, Done: 6, Total: 6},
		}
	}
	if !base().Complete() {
		t.Fatal("fully covered task should be complete")
	}

	withAssetOpen := base()
	withAssetOpen.AssetDims.Open = 1
	if withAssetOpen.Complete() {
		t.Fatal("open asset dims must block completion")
	}

	withHostOpen := base()
	withHostOpen.HostDims.Open = 1
	if withHostOpen.Complete() {
		t.Fatal("open host dims must block completion")
	}
}

func TestCoverageViewSummary(t *testing.T) {
	var nilView *CoverageView
	if got := nilView.Summary(); got != "覆盖度：未知" {
		t.Fatalf("nil summary = %q", got)
	}
	if got := (&CoverageView{}).Summary(); got != "覆盖度：尚未开始" {
		t.Fatalf("empty summary = %q", got)
	}
	v := &CoverageView{
		Assets:    CoverageAssets{Enabled: true, Total: 10, Tested: 4},
		AssetDims: CoverageDims{Subjects: 4, Done: 12, Total: 20, Open: 2},
		HostDims:  CoverageDims{Subjects: 1, Done: 6, Total: 6},
	}
	s := v.Summary()
	for _, want := range []string{"4/10 个资产已触达", "五维 12/20 格", "2 个资产未过完", "内网六维 6/6 格"} {
		if !strings.Contains(s, want) {
			t.Fatalf("summary missing %q: %s", want, s)
		}
	}
}
