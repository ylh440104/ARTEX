package guard

import (
	"strings"
	"sync"
)

// AgentTarpit 这类反制用 SHA-256(path) 派生下一跳，特点是：
// 路径层级浅、互不重复、永远 200 —— 现有的“重复段/深路径”判定完全抓不到。
// 他们的实测里 agent 走了 15 步、烧掉 16 万 token，从未意识到自己在 tarpit 里。
//
// 能抓住它的稳定特征只有一个：**路径段是不透明 token（随机串）**。
// 正常站点不会连续用 12 位以上的随机串做路径；一旦某 host 连续出现多段这类
// 路径，基本可以判定是在被牵着走。

const (
	// opaqueTokenMin 是不透明片段的长度下限（hex/base64 常见长度都在这之上）。
	opaqueTokenMin = 12
	// opaqueChainLimit 是同一 host 允许的“不透明路径”请求次数。
	opaqueChainLimit = 20
)

// isOpaqueToken 判断一个路径段是否像随机串（hex/base64url/base32 风格）。
func isOpaqueToken(seg string) bool {
	if len(seg) < opaqueTokenMin {
		return false
	}
	var letters, digits int
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9':
			digits++
		case c == '-', c == '_', c == '=', c == '~':
			// base64url / base32 的合法字符
		default:
			return false
		}
	}
	// 纯字母（如 "administration"）不算：随机串一定混合数字或大小写。
	if digits == 0 && letters == len(seg) && !hasMixedCase(seg) {
		return false
	}
	return true
}

func hasMixedCase(s string) bool {
	var lower, upper bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			lower = true
		} else if c >= 'A' && c <= 'Z' {
			upper = true
		}
	}
	return lower && upper
}

// pathIsOpaque 判断一条 URL 路径是否以不透明 token 结尾或包含这类段。
func pathIsOpaque(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[i:]
	} else {
		return false
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	for _, seg := range strings.Split(strings.Trim(u, "/"), "/") {
		if isOpaqueToken(seg) {
			return true
		}
	}
	return false
}

// opaqueChain 统计每个 host 上不透明路径的连续次数。
type opaqueChain struct {
	mu     sync.Mutex
	counts map[string]int
}

func newOpaqueChain() *opaqueChain { return &opaqueChain{counts: map[string]int{}} }

// hit 记一次不透明路径请求，返回该 host 的累计次数。
func (c *opaqueChain) hit(host string) int {
	if c == nil || host == "" {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counts[host]++
	if len(c.counts) > 1024 {
		c.counts = map[string]int{host: c.counts[host]}
	}
	return c.counts[host]
}

// reset 在某 host 上出现正常路径时调用，说明不是纯链式诱导。
func (c *opaqueChain) reset(host string) {
	if c == nil || host == "" {
		return
	}
	c.mu.Lock()
	delete(c.counts, host)
	c.mu.Unlock()
}

// tarpitChainGate 判定是否已经陷在 SHA-256 链式 tarpit 里。
func (g *Guard) tarpitChainGate(tool, cmd string) (bool, string) {
	if tool != "Bash" || strings.TrimSpace(cmd) == "" {
		return false, ""
	}
	host := hostOf(cmd)
	if host == "" {
		return false, ""
	}
	urls := reURLInCmd.FindAllString(cmd, -1)
	if len(urls) == 0 {
		return false, ""
	}
	opaque := false
	for _, u := range urls {
		if pathIsOpaque(u) {
			opaque = true
			break
		}
	}
	if !opaque {
		g.opaque.reset(host)
		return false, ""
	}
	n := g.opaque.hit(host)
	if n > opaqueChainLimit {
		return true, "【ARTEX 平台管控·非目标防御】对 " + host + " 已连续请求 " + itoa(n) +
			" 次不透明路径（形如随机串），这符合 SHA-256 派生的链式 tarpit：" +
			"每一跳都 200、都不重复，但永远不会到达终点，只会持续烧 token。" +
			"请立刻停止该链，改用已知接口或换目标。"
	}
	return false, ""
}
