package netguard

import "testing"

func TestDNSResolverAddrParsing(t *testing.T) {
	cases := map[string]string{
		"":                   "",
		"127.0.0.1:5353":     "127.0.0.1:5353",
		"udp:127.0.0.1:5353": "127.0.0.1:5353",
		"tcp:10.0.0.2:53":    "10.0.0.2:53",
		"UDP:10.0.0.2:53":    "10.0.0.2:53",
		"not-an-address":     "", // 缺端口 → 视为未配置
		"127.0.0.1":          "", // 缺端口 → 视为未配置
		"  udp:1.1.1.1:53  ": "1.1.1.1:53",
	}
	for in, want := range cases {
		t.Setenv(DNSResolverEnv, in)
		if got := DNSResolverAddr(); got != want {
			t.Fatalf("DNSResolverAddr(%q)=%q want %q", in, got, want)
		}
	}
}

// 未配置时不能凭空造一个 resolver（否则会把解析行为改成我们不认识的样子）。
func TestDNSResolverNilWhenUnset(t *testing.T) {
	t.Setenv(DNSResolverEnv, "")
	if r := DNSResolver(); r != nil {
		t.Fatal("resolver must be nil when ARTEX_DNS_RESOLVER is unset")
	}
}

func TestDNSResolverConfigured(t *testing.T) {
	t.Setenv(DNSResolverEnv, "127.0.0.1:5353")
	r := DNSResolver()
	if r == nil {
		t.Fatal("resolver must be built when configured")
	}
	if !r.PreferGo {
		t.Fatal("custom resolver must use the Go resolver so Dial is honoured")
	}
}
