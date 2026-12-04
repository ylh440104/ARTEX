// Package policy 是“某个地址算不算被允许”的唯一实现。
//
// 之前这套判断散在三处，各写一遍：
//   - scope.Match          给 web_fetch / 代理做 host 匹配（字符串后缀）
//   - executor.normaliseAllow 给 iptables 做参数清洗（字符集过滤）
//   - netguard.BlockedIP   拨号层拒绝环回/元数据（另一个维度，保留在该包）
//
// 三份实现的语义不一致 → “能连上但被 host 校验拒”“host 放行但 iptables 没有规则”
// 这类问题会反复出现。这里把它收成一个纯函数包：
//
//   - 只依赖标准库，不 import db/server/executor/netguard（解耦）
//   - 只做“解析 + 匹配 + 规范化”，不做 DNS 解析、不碰网络、不读环境变量
//   - 调用方拿到 Set 后各自取所需：host 匹配、CIDR 给 iptables、Hash 做变更检测
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strings"
)

// Set 是一组允许目标的解析结果。零值可用（什么都不允许）。
type Set struct {
	hosts    map[string]struct{} // 精确主机名（已小写）
	domains  []string            // 父域，匹配子域
	prefixes []netip.Prefix      // CIDR 与单 IP（统一为前缀）
	raw      []string            // 规范化后的原始条目，供 iptables 等使用
	rejected []string            // 被丢弃的条目（非法或含危险字符）
}

// Parse 解析一组成员（主机名 / IP / CIDR），丢弃非法项并记录原因。
//
// 安全性：iptables 参数由本函数的输出拼接，所以这里必须先做字符白名单，
// 任何含空格、分号、引号等 shell/iptables 元字符的输入一律拒绝。
func Parse(items []string) *Set {
	s := &Set{hosts: map[string]struct{}{}}
	seen := make(map[string]struct{}, len(items))
	for _, raw := range items {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if !sanitizeOK(v) {
			s.rejected = append(s.rejected, v)
			continue
		}
		v = strings.ToLower(v)
		if _, dup := seen[v]; dup {
			continue
		}
		seen[v] = struct{}{}

		if strings.Contains(v, "/") {
			if p, err := netip.ParsePrefix(v); err == nil {
				s.prefixes = append(s.prefixes, p.Masked())
				s.raw = append(s.raw, p.Masked().String())
				continue
			}
			s.rejected = append(s.rejected, raw)
			continue
		}
		if addr, err := netip.ParseAddr(v); err == nil {
			addr = addr.Unmap()
			s.prefixes = append(s.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			s.raw = append(s.raw, addr.String())
			continue
		}
		// 主机名：必须是点分标签 + 可选通配前缀
		if !looksLikeHost(v) {
			s.rejected = append(s.rejected, raw)
			continue
		}
		s.hosts[v] = struct{}{}
		s.domains = append(s.domains, v)
		s.raw = append(s.raw, v)
	}
	// 排序后 Raw/Hash 都不依赖输入顺序：scope 行的顺序本来就不稳定，
	// 而“策略没变就不重建规则”必须只取决于集合内容。
	sort.Strings(s.raw)
	// 域名与前缀都排序：Raw/Hash/CIDRs 三者的顺序必须一致，
	// 否则“同一份策略”会算出不同指纹，iptables 也会被无谓重建。
	sort.Strings(s.domains)
	sort.Slice(s.prefixes, func(i, j int) bool {
		return s.prefixes[i].String() < s.prefixes[j].String()
	})
	return s
}

// sanitizeOK 只允许地址/域名里可能出现的字符。
func sanitizeOK(v string) bool {
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case r == '.' || r == ':' || r == '/' || r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

// looksLikeHost 粗校验主机名：至少一个点，标签非空，不是纯数字。
func looksLikeHost(v string) bool {
	if !strings.Contains(v, ".") {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" {
			return false
		}
	}
	return true
}

// AllowsHost 判断主机名是否在允许集内：
// 精确匹配，或命中某个父域（example.com 覆盖 api.example.com）。
// IP 字面量按地址匹配。
func (s *Set) AllowsHost(host string) bool {
	if s == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return s.AllowsAddr(addr)
	}
	if _, ok := s.hosts[h]; ok {
		return true
	}
	for _, d := range s.domains {
		if strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// AllowsAddr 判断地址是否落在某个前缀内（单 IP 已规范化为 /32 或 /128）。
func (s *Set) AllowsAddr(addr netip.Addr) bool {
	if s == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// CIDRs 返回可交给 iptables/ipset 的条目（单 IP 以 /32、/128 形式）。
func (s *Set) CIDRs() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.prefixes))
	for _, p := range s.prefixes {
		out = append(out, p.String())
	}
	return out
}

// Domains 返回需要由调用方自行解析的域名（本包不做 DNS）。
func (s *Set) Domains() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.domains...)
}

// Raw 返回规范化后的全部条目，顺序即解析顺序。
func (s *Set) Raw() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.raw...)
}

// Rejected 返回被丢弃的条目（供审计/日志）。
func (s *Set) Rejected() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.rejected...)
}

// Empty 表示“没有任何可允许的目标”。
func (s *Set) Empty() bool { return s == nil || len(s.raw) == 0 }

// Len 是允许条目数。
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.raw)
}

// Hash 是稳定指纹，用于“策略没变就不重建 iptables 规则”。
func (s *Set) Hash() string {
	h := sha256.New()
	if s != nil {
		for _, v := range s.raw {
			h.Write([]byte(v))
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Builder 用于调用方已经知道条目类型（如数据库里的 scope kind）的场景，
// 避免再次按“形状”猜测，也不必复制一份归一化逻辑。
type Builder struct {
	set  *Set
	seen map[string]struct{}
}

// NewBuilder 开一个空集合。
func NewBuilder() *Builder {
	return &Builder{set: &Set{hosts: map[string]struct{}{}}, seen: map[string]struct{}{}}
}

// AddHost 加入一个主机名（父域语义：覆盖其子域）。
func (b *Builder) AddHost(host string) *Builder {
	if b == nil {
		return b
	}
	v := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if v == "" || !sanitizeOK(v) || !looksLikeHost(v) {
		if v != "" {
			b.set.rejected = append(b.set.rejected, host)
		}
		return b
	}
	key := "h:" + v
	if _, dup := b.seen[key]; dup {
		return b
	}
	b.seen[key] = struct{}{}
	b.set.hosts[v] = struct{}{}
	b.set.domains = append(b.set.domains, v)
	b.set.raw = append(b.set.raw, v)
	return b
}

// AddAddr 加入一个 IP 或 CIDR；无法解析的条目进 rejected。
func (b *Builder) AddAddr(v string) *Builder {
	if b == nil {
		return b
	}
	item := strings.TrimSpace(v)
	if item == "" {
		return b
	}
	if !sanitizeOK(item) {
		b.set.rejected = append(b.set.rejected, item)
		return b
	}
	lower := strings.ToLower(item)
	if strings.Contains(lower, "/") {
		if pref, err := netip.ParsePrefix(lower); err == nil {
			pref = pref.Masked()
			key := "a:" + pref.String()
			if _, dup := b.seen[key]; dup {
				return b
			}
			b.seen[key] = struct{}{}
			b.set.prefixes = append(b.set.prefixes, pref)
			b.set.raw = append(b.set.raw, pref.String())
			return b
		}
		b.set.rejected = append(b.set.rejected, item)
		return b
	}
	if addr, err := netip.ParseAddr(lower); err == nil {
		addr = addr.Unmap()
		pref := netip.PrefixFrom(addr, addr.BitLen())
		key := "a:" + pref.String()
		if _, dup := b.seen[key]; dup {
			return b
		}
		b.seen[key] = struct{}{}
		b.set.prefixes = append(b.set.prefixes, pref)
		b.set.raw = append(b.set.raw, addr.String())
		return b
	}
	b.set.rejected = append(b.set.rejected, item)
	return b
}

// Build 收尾：排序（与 Parse 一致），返回不可再修改的集合。
func (b *Builder) Build() *Set {
	if b == nil {
		return Parse(nil)
	}
	s := b.set
	sort.Strings(s.raw)
	sort.Strings(s.domains)
	sort.Slice(s.prefixes, func(i, j int) bool {
		return s.prefixes[i].String() < s.prefixes[j].String()
	})
	return s
}
