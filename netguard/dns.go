package netguard

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

// DNS 是被忽视的归因面：即使 HTTP 走了代理，名字解析仍可能由本机直连完成，
// 目标侧的权威 NS 照样能看到“谁在什么时间查了哪个子域”。upstream 的
// GHSA-g68q-fv54-w5x3 说的就是这条（enrichment 把目标域名送到代理路径之外）。
//
// 处置：允许把解析器指到我们自己控制的入口（例如 CDT 隧道另一侧的 dnsmasq）。
// 未配置时保持系统默认，不改变现有行为。

// DNSResolverEnv 指定解析器地址（host:port，支持 127.0.0.1:5353 这类）。
const DNSResolverEnv = "ARTEX_DNS_RESOLVER"

// DNSResolverAddr 返回配置的解析器地址；未配置返回空。
func DNSResolverAddr() string {
	v := strings.TrimSpace(os.Getenv(DNSResolverEnv))
	if v == "" {
		return ""
	}
	// 允许带 udp:/tcp: 前缀（与 dnsx 的写法对齐），这里剥掉。
	for _, p := range []string{"udp:", "tcp:", "udp4:", "tcp4:"} {
		if strings.HasPrefix(strings.ToLower(v), p) {
			v = v[len(p):]
			break
		}
	}
	if _, _, err := net.SplitHostPort(v); err != nil {
		return ""
	}
	return v
}

// DNSResolver 返回指向 ARTEX_DNS_RESOLVER 的 *net.Resolver；未配置返回 nil。
// 把它挂到 Dialer.Resolver 上，Go 的 HTTP 客户端就会走这条解析路径。
func DNSResolver() *net.Resolver {
	addr := DNSResolverAddr()
	if addr == "" {
		return nil
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			// 配置的是 udp 解析器；network 由 Go 传入，这里统一按 udp 走，
			// 大响应会被内核截断——解析 A/AAAA 足够。
			return d.DialContext(ctx, "udp", addr)
		},
	}
}
