package policy

import (
	"net/netip"
	"strings"
	"testing"
)

// Builder 用于调用方已经知道条目类型（scope 行的 kind）的场景：
// kind=ip 的裸值不该被当成主机名，kind=domain 的值也不该走地址解析。
func TestBuilderRespectsDeclaredKind(t *testing.T) {
	s := NewBuilder().
		AddHost("example.com").
		AddAddr("203.0.113.10").
		AddAddr("198.51.100.0/24").
		Build()

	if !s.AllowsHost("api.example.com") {
		t.Fatal("host entry must cover subdomains")
	}
	if !s.AllowsAddr(mustAddr(t, "203.0.113.10")) {
		t.Fatal("ip entry missing")
	}
	if !s.AllowsAddr(mustAddr(t, "198.51.100.9")) {
		t.Fatal("cidr entry missing")
	}
	if s.AllowsHost("203.0.113.10") == false {
		t.Fatal("ip literal should also match via host form")
	}
}

// 注入与非法值必须进 rejected，不能静默接受（它们会被拼进 iptables）。
func TestBuilderRejectsBadValues(t *testing.T) {
	s := NewBuilder().
		AddHost("evil; rm -rf /").
		AddAddr("10.0.0.1 -j DROP").
		AddAddr("10.0.0.0/99").
		AddHost("localhost"). // 没有点，不是可路由的域名
		Build()

	if s.Len() != 0 {
		t.Fatalf("accepted bad values: %v", s.Raw())
	}
	if len(s.Rejected()) != 4 {
		t.Fatalf("rejected=%v", s.Rejected())
	}
}

func TestBuilderDedupes(t *testing.T) {
	s := NewBuilder().
		AddHost("example.com").
		AddHost("Example.COM").
		AddAddr("203.0.113.10").
		AddAddr("203.0.113.10").
		Build()
	if s.Len() != 2 {
		t.Fatalf("len=%d raw=%v", s.Len(), s.Raw())
	}
}

// Builder 产出的顺序必须与 Parse 一致，否则同一份策略两种指纹。
func TestBuilderMatchesParseOrdering(t *testing.T) {
	viaBuilder := NewBuilder().
		AddHost("b.example.com").
		AddHost("a.example.com").
		AddAddr("203.0.113.10").
		AddAddr("198.51.100.0/24").
		Build()

	viaParse := Parse([]string{
		"b.example.com", "a.example.com",
		"203.0.113.10", "198.51.100.0/24",
	})

	if strings.Join(viaBuilder.CIDRs(), ",") != strings.Join(viaParse.CIDRs(), ",") {
		t.Fatalf("cidr order differs: %v vs %v", viaBuilder.CIDRs(), viaParse.CIDRs())
	}
	if strings.Join(viaBuilder.Domains(), ",") != strings.Join(viaParse.Domains(), ",") {
		t.Fatalf("domain order differs: %v vs %v", viaBuilder.Domains(), viaParse.Domains())
	}
}

func mustAddr(t *testing.T, v string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(v)
	if err != nil {
		t.Fatalf("parse %s: %v", v, err)
	}
	return a
}
