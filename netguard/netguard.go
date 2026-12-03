// Package netguard is the single outbound-address policy for every server-side
// HTTP client (notify webhooks, custom "http" tools, MCP servers).
//
// Agents can create HTTP tools and MCP servers on their own, so a target that
// talks a worker into registering one would otherwise get a request issued from
// the console's network position: cloud metadata (169.254.169.254), the console
// itself on 127.0.0.1, or any internal service reachable from the container.
//
// The check lives in the dialer so DNS rebinding cannot walk around it: the IP
// is inspected when the connection is established, not when the URL is saved.
package netguard

import (
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

// AllowLocalEnv disables the policy (loopback and link-local become reachable).
// ARTEX_NOTIFY_ALLOW_LOCAL is the older, notify-specific spelling.
const AllowLocalEnv = "ARTEX_ALLOW_LOCAL_TARGETS"

// AllowLocal reports whether the operator explicitly opted out.
func AllowLocal() bool {
	for _, name := range []string{AllowLocalEnv, "ARTEX_NOTIFY_ALLOW_LOCAL"} {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "1" || strings.EqualFold(v, "true") {
			return true
		}
	}
	return false
}

// BlockedIP reports whether an address must not be dialled by default.
//
// Loopback, link-local (which is where cloud metadata lives), unspecified and
// multicast are refused. RFC1918 stays reachable on purpose: self-hosted
// services on a private network are a normal deployment, and blocking them
// would break the product for everyone.
func BlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// upstream GHSA-663x-j57m-jq83：IsUnspecified 只认 0.0.0.0 本身，
	// 0.0.0.1 这类 0.0.0.0/8 里的地址会在 Linux 上被当作“本机”路由，
	// 等于绕过环回保护。整段按非公网处理。
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 {
		return true
	}
	return false
}

// DialControl is an http.Transport dial hook enforcing BlockedIP.
func DialControl(_, address string, _ syscall.RawConn) error {
	if AllowLocal() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		if BlockedIP(ip) {
			return &net.OpError{Op: "dial", Net: "tcp", Err: errBlockedAddress}
		}
		return nil
	}
	// A hostname here means the dialer already resolved it; resolve again so the
	// policy sees the address the connection will actually use.
	ips, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if BlockedIP(ip) {
			return &net.OpError{Op: "dial", Net: "tcp", Err: errBlockedAddress}
		}
	}
	return nil
}

type blockedAddressError struct{}

func (blockedAddressError) Error() string {
	return "destination is not allowed (loopback / link-local / metadata); set ARTEX_ALLOW_LOCAL_TARGETS=1 (or ARTEX_NOTIFY_ALLOW_LOCAL=1) to allow it"
}

var errBlockedAddress = blockedAddressError{}

// DialControlAllowLoopback is the policy for operator-installed local services
// (a sidecar MCP on 127.0.0.1 is normal). Cloud metadata, link-local, multicast
// and unspecified stay blocked, because those are never a legitimate MCP target.
func DialControlAllowLoopback(_, address string, _ syscall.RawConn) error {
	if AllowLocal() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := net.LookupIP(host)
		if err != nil {
			return err
		}
		for _, resolved := range ips {
			if blockedExceptLoopback(resolved) {
				return &net.OpError{Op: "dial", Net: "tcp", Err: errBlockedAddress}
			}
		}
		return nil
	}
	if blockedExceptLoopback(ip) {
		return &net.OpError{Op: "dial", Net: "tcp", Err: errBlockedAddress}
	}
	return nil
}

// blockedExceptLoopback is BlockedIP minus the loopback clause.
func blockedExceptLoopback(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// HardenTransportAllowingLoopback is HardenTransport with the softer policy.
func HardenTransportAllowingLoopback(tr *http.Transport) *http.Transport {
	if tr == nil {
		tr = &http.Transport{}
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: DialControlAllowLoopback, Resolver: DNSResolver()}
	tr.DialContext = dialer.DialContext
	return tr
}

// HardenTransport installs the policy on tr, keeping any TLS or proxy settings
// the caller already made.
func HardenTransport(tr *http.Transport) *http.Transport {
	if tr == nil {
		tr = &http.Transport{}
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: DialControl, Resolver: DNSResolver()}
	tr.DialContext = dialer.DialContext
	return tr
}
