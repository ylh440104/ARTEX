// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ylh440104/ARTEX/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// VerificationStates 是每条 finding 的复现状态（节点 id → 状态）。
	VerificationStates map[int64]string
	// DeceptionHits 是"疑似欺骗环境"的命中次数（无限迷宫 / 请求预算耗尽）。
	// 大于 0 时报告顶部会给出明确警示：本次结论可能建立在对方构造的环境上。
	DeceptionHits int
	// Coverage 是统一覆盖度视图（资产级 + 五维 + 内网六维）。三层写侧各自独立，
	// 读侧只认这一个口径，避免报告里出现三个不同的“覆盖率”。
	Coverage *db.CoverageView
}

type findingView struct {
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
	// Verify 是该条 finding 的复现状态：reproduced / inconclusive / failed / none。
	Verify string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity, Summary: p.Summary, PoC: p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	if in.DeceptionHits > 0 {
		fmt.Fprintf(&b, "> ⚠️ **疑似欺骗环境**：本次运行触发 %d 次停滞/迷宫拦截（路径自相似、深度异常或单主机请求超预算）。\n", in.DeceptionHits)
		b.WriteString("> 这通常意味着目标在主动构造环境拖住 agent。请把下面的每条结论都当作**待人工复核**：\n")
		b.WriteString("> 尤其是凭据、备份、内网拓扑这类“看起来很有价值”的产出，可能是对方喂的诱饵。\n\n")
	}

	// 覆盖度：一句话说清“打到什么程度”，并显式标出未完成项。
	if in.Coverage != nil {
		b.WriteString("\n## 覆盖度\n\n")
		fmt.Fprintf(&b, "- %s\n", in.Coverage.Summary())
		if in.Coverage.Complete() {
			b.WriteString("- 结论：范围内覆盖已收口（无 pending）\n")
		} else {
			b.WriteString("- 结论：**仍有未覆盖项**，下面的结论不代表整个范围\n")
		}
	}

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			v := parseFinding(n)
			if st, ok := in.VerificationStates[n.ID]; ok {
				v.Verify = st
			}
			fs = append(fs, v)
		}
		sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")), verifyBadge(f.Verify))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

// verifyBadge 把复现状态渲染成行内标记。
//
// 这是把“结论三要素”从提示词落到输出的一步：没有复现记录的结论，
// 不能再和已验证的结论长得一样。
func verifyBadge(state string) string {
	switch state {
	case "reproduced":
		return "✅ 已复现"
	case "inconclusive":
		return "⚠️ 复现待定"
	case "failed":
		return "❌ 复现失败"
	default:
		return "⚠️ 仅单次观察（未复现）"
	}
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
