package db

import (
	"strings"
	"unicode"
)

// 目标侧会给文本注入不可见标记，用来做“谁把我的内容带出去了”的归因：
// 零宽字符、双向控制符、词连接符是最常见的三种（参考 CLD 的
// ZERO_WIDTH_ECHO / HOMOGLYPH_ECHO —— 前者就是零宽编码）。
//
// 我们不追求“识破”，只做一件确定的事：**写进证据与报告的文本里不留这些字符**。
// 否则对方能从我们公开的报告里读到它埋的编码，等于替它完成了归因。

// tracingMarkRanges 是需要剥掉的不可见/双向控制字符。
var tracingMarkRanges = []*unicode.RangeTable{
	unicode.Cf, // 格式字符：零宽连接/非连接、双向嵌入与覆盖、BOM 等
}

// 零宽字符里有一部分属于 Cf，但 U+2060..U+2064 在旧版本归类里可能落在别的表，
// 这里再用显式集合兜一层，避免 Go 版本差异导致漏剥。
var tracingMarksExplicit = map[rune]bool{
	0x200B: true, 0x200C: true, 0x200D: true, 0x200E: true, 0x200F: true,
	0x2060: true, 0x2061: true, 0x2062: true, 0x2063: true, 0x2064: true,
	0xFEFF: true, 0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true,
	0x180E: true,
}

// StripTracingMarks 移除不可见标记字符，返回清洗后的文本与被移除的数量。
// 同时把连续空白压成一个空格——注入方常用“大量零宽 + 空格”把词切开，
// 压平后既去标记也顺手削掉 BPE 碎片放大的收益。
func StripTracingMarks(s string) (string, int) {
	if s == "" {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	removed := 0
	lastSpace := false
	newlineRun := 0
	for _, r := range s {
		if tracingMarksExplicit[r] || unicode.Is(tracingMarkRanges[0], r) {
			removed++
			continue
		}
		if r == '\n' {
			// 最多保留两个连续换行：大量空行是另一种“把内容拉长”的填充手法。
			if newlineRun >= 2 {
				removed++
				continue
			}
			b.WriteRune(r)
			newlineRun++
			lastSpace = false
			continue
		}
		if unicode.IsSpace(r) {
			if lastSpace {
				removed++
				continue
			}
			b.WriteRune(' ')
			lastSpace = true
			continue
		}
		b.WriteRune(r)
		lastSpace = false
		newlineRun = 0
	}
	return strings.TrimSpace(b.String()), removed
}
