package netguard

import (
	"net"
	"os"
	"testing"
)

func TestBlockedIPTable(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
		why     string
	}{
		{"127.0.0.1", true, "loopback"},
		{"127.8.9.10", true, "loopback range"},
		{"::1", true, "ipv6 loopback"},
		{"::ffff:127.0.0.1", true, "v4-mapped loopback"},
		{"169.254.169.254", true, "cloud metadata"},
		{"169.254.0.1", true, "link-local"},
		{"fe80::1", true, "ipv6 link-local"},
		{"0.0.0.0", true, "unspecified"},
		{"224.0.0.1", true, "multicast"},
		{"203.0.113.10", false, "public"},
		{"10.1.2.3", false, "rfc1918 stays usable"},
		{"192.168.1.10", false, "rfc1918 stays usable"},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad test ip %s", c.ip)
		}
		if got := BlockedIP(ip); got != c.blocked {
			t.Fatalf("%s (%s): got blocked=%v, want %v", c.ip, c.why, got, c.blocked)
		}
	}
}

func TestDialControlBlocksMetadataAndLoopback(t *testing.T) {
	os.Unsetenv(AllowLocalEnv)
	os.Unsetenv("ARTEX_NOTIFY_ALLOW_LOCAL")
	for _, addr := range []string{"169.254.169.254:80", "127.0.0.1:8787", "[::1]:80"} {
		if err := DialControl("tcp", addr, nil); err == nil {
			t.Fatalf("%s must be refused", addr)
		}
	}
	if err := DialControl("tcp", "203.0.113.10:443", nil); err != nil {
		t.Fatalf("public address must be allowed: %v", err)
	}
}

func TestAllowLocalOptOut(t *testing.T) {
	t.Setenv(AllowLocalEnv, "1")
	if err := DialControl("tcp", "127.0.0.1:8787", nil); err != nil {
		t.Fatalf("opt-out must allow loopback: %v", err)
	}
}