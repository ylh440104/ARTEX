package netguard

import (
	"net"
	"testing"
)

func localNonLoopbackIP(t *testing.T) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			return n.IP
		}
	}
	t.Skip("no non-loopback interface on this host")
	return nil
}

func TestIsSelfFlagsOwnAddresses(t *testing.T) {
	t.Setenv(AllowSelfEnv, "")

	if !IsSelf(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback is this machine")
	}
	own := localNonLoopbackIP(t)
	if !IsSelf(own) {
		t.Fatalf("interface address %s not recognised as self", own)
	}
	// Anything inside a network this host sits on counts too: that is exactly the
	// "target resolves to our own bridge" case.
	addrs, nets := loadLocal()
	if len(nets) == 0 {
		t.Skip("no interface networks")
	}
	_ = addrs
	candidate := nets[0]
	probe := candidate.IP.Mask(candidate.Mask)
	if !IsSelf(probe) {
		t.Fatalf("network address %s not recognised as self", probe)
	}
}

func TestIsSelfIgnoresForeignAddresses(t *testing.T) {
	t.Setenv(AllowSelfEnv, "")
	if IsSelf(net.ParseIP("203.0.113.10")) {
		t.Fatal("TEST-NET address must not be treated as self")
	}
	if IsSelf(nil) {
		t.Fatal("nil must not be self")
	}
}

func TestAllowSelfOptOut(t *testing.T) {
	t.Setenv(AllowSelfEnv, "1")
	if IsSelf(net.ParseIP("127.0.0.1")) {
		t.Fatal("opt-out must allow self-targeting")
	}
}