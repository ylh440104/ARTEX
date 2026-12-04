package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseClassifiesEntries(t *testing.T) {
	s := Parse([]string{
		"example.com",
		"API.Example.com", // 大小写归一
		"10.0.0.0/24",
		"192.0.2.7",
		"2001:db8::/32",
		"2001:db8::1",
		"example.com", // 重复
		"",            // 空
	})
	if s.Len() != 6 {
		t.Fatalf("len=%d want 6, raw=%v", s.Len(), s.Raw())
	}
	domains := s.Domains()
	if len(domains) != 2 {
		t.Fatalf("domains=%v", domains)
	}
	cidrs := s.CIDRs()
	// 单 IP 必须变成 /32 或 /128，否则 iptables 规则不合法
	joined := strings.Join(cidrs, ",")
	for _, want := range []string{"10.0.0.0/24", "192.0.2.7/32", "2001:db8::/32", "2001:db8::1/128"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("cidrs missing %s: %v", want, cidrs)
		}
	}
}

// iptables 参数由这些值拼出来：任何元字符都必须被拒，而不是“转义后使用”。
func TestParseRejectsDangerousInput(t *testing.T) {
	bad := []string{
		"example.com; rm -rf /",
		"10.0.0.1 -j DROP",
		"`whoami`.example.com",
		"$(id).example.com",
		"a'b.com",
		`a"b.com`,
		"a|b.com",
	}
	s := Parse(bad)
	if s.Len() != 0 {
		t.Fatalf("dangerous entries accepted: %v", s.Raw())
	}
	if len(s.Rejected()) != len(bad) {
		t.Fatalf("rejected=%v", s.Rejected())
	}
}

func TestParseRejectsInvalidShapes(t *testing.T) {
	s := Parse([]string{"not-a-host", "10.0.0.0/99", ".leading.dot", "trailing.dot."})
	if s.Len() != 0 {
		t.Fatalf("invalid shapes accepted: %v", s.Raw())
	}
}

func TestAllowsHost(t *testing.T) {
	s := Parse([]string{"example.com", "192.0.2.7", "10.0.0.0/24"})
	cases := map[string]bool{
		"example.com":         true,
		"api.example.com":     true,  // 父域覆盖子域
		"Api.Example.COM":     true,  // 大小写
		"example.com.":        true,  // 尾点
		"notexample.com":      false, // 不能是后缀误匹配
		"example.com.evil.io": false,
		"192.0.2.7":           true,
		"192.0.2.8":           false,
		"10.0.0.55":           true,
		"10.0.1.55":           false,
		"":                    false,
	}
	for host, want := range cases {
		if got := s.AllowsHost(host); got != want {
			t.Fatalf("AllowsHost(%q)=%v want %v", host, got, want)
		}
	}
}

func TestAllowsAddrHandlesMappedIPv4(t *testing.T) {
	s := Parse([]string{"192.0.2.7"})
	mapped := netip.MustParseAddr("::ffff:192.0.2.7")
	if !s.AllowsAddr(mapped) {
		t.Fatal("IPv4-mapped form must match the IPv4 entry")
	}
}

func TestEmptyAndNil(t *testing.T) {
	if !Parse(nil).Empty() {
		t.Fatal("empty parse should be Empty")
	}
	var nilSet *Set
	if nilSet.AllowsHost("example.com") || nilSet.AllowsAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("nil set must allow nothing")
	}
	if nilSet.Len() != 0 || nilSet.CIDRs() != nil || nilSet.Domains() != nil {
		t.Fatal("nil set accessors must be safe")
	}
}

// Hash 用于“策略没变就不重建规则”，所以必须稳定且对顺序不敏感。
func TestHashStableAndOrderInsensitive(t *testing.T) {
	a := Parse([]string{"example.com", "10.0.0.0/24"})
	b := Parse([]string{"10.0.0.0/24", "example.com"})
	if a.Hash() != b.Hash() {
		t.Fatalf("hash should ignore input order: %s vs %s", a.Hash(), b.Hash())
	}
	c := Parse([]string{"example.com"})
	if a.Hash() == c.Hash() {
		t.Fatal("different sets must hash differently")
	}
}
