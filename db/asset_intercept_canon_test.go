package db

import "testing"

// upstream GHSA-3vq4-8vww-6v2r：规则里的 IP/域名写法不统一时永远匹配不上，
// 于是本该被拦的资产照旧入库。匹配前必须规范化。
func TestAssetInterceptNonCanonicalSpellings(t *testing.T) {
	cases := []struct {
		name    string
		rule    AssetInterceptRule
		ips     []string
		domains []string
		wantHit bool
	}{
		{
			name:    "ipv4-mapped exact_ip",
			rule:    AssetInterceptRule{Kind: "exact_ip", Pattern: "::ffff:127.0.0.1", Enabled: true},
			ips:     []string{"127.0.0.1"},
			wantHit: true,
		},
		{
			name:    "expanded ipv6 exact_ip",
			rule:    AssetInterceptRule{Kind: "exact_ip", Pattern: "2001:0db8:0000:0000:0000:0000:0000:0001", Enabled: true},
			ips:     []string{"2001:db8::1"},
			wantHit: true,
		},
		{
			name:    "upper-case fuzzy_ip",
			rule:    AssetInterceptRule{Kind: "fuzzy_ip", Pattern: "2001:DB8", Enabled: true},
			ips:     []string{"2001:db8::5"},
			wantHit: true,
		},
		{
			name:    "trailing-dot domain",
			rule:    AssetInterceptRule{Kind: "exact_domain", Pattern: "Example.COM.", Enabled: true},
			domains: []string{"example.com"},
			wantHit: true,
		},
		{
			name:    "upper-case fuzzy domain",
			rule:    AssetInterceptRule{Kind: "fuzzy_domain", Pattern: "EXAMPLE", Enabled: true},
			domains: []string{"api.example.com"},
			wantHit: true,
		},
		{
			name:    "unrelated host stays allowed",
			rule:    AssetInterceptRule{Kind: "exact_domain", Pattern: "example.com", Enabled: true},
			domains: []string{"example.org"},
			wantHit: false,
		},
	}

	for _, tc := range cases {
		_, _, hit := MatchAssetInterceptRules([]AssetInterceptRule{tc.rule}, tc.domains, tc.ips, nil)
		if hit != tc.wantHit {
			t.Fatalf("%s: hit=%v want %v", tc.name, hit, tc.wantHit)
		}
	}
}
