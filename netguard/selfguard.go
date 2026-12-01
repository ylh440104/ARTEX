package netguard

import (
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// AllowSelfEnv re-enables targeting the console's own addresses.
const AllowSelfEnv = "ARTEX_ALLOW_SELF_TARGET"

// localCache holds the machine's own addresses and directly-attached networks.
// Enumerating interfaces on every request would be wasteful, and the set changes
// rarely (container start, VPN up).
var localCache struct {
	sync.Mutex
	at    time.Time
	addrs []net.IP
	nets  []*net.IPNet
}

const localCacheTTL = 30 * time.Second

func loadLocal() ([]net.IP, []*net.IPNet) {
	localCache.Lock()
	defer localCache.Unlock()
	if time.Since(localCache.at) < localCacheTTL {
		return localCache.addrs, localCache.nets
	}
	addrs, nets := localAddresses()
	localCache.addrs, localCache.nets, localCache.at = addrs, nets, time.Now()
	return addrs, nets
}

func localAddresses() ([]net.IP, []*net.IPNet) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var addrs []net.IP
	var nets []*net.IPNet
	for _, iface := range ifaces {
		list, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range list {
			switch v := a.(type) {
			case *net.IPNet:
				addrs = append(addrs, v.IP)
				nets = append(nets, v)
			case *net.IPAddr:
				addrs = append(addrs, v.IP)
			}
		}
	}
	return addrs, nets
}

// AllowSelf reports whether the operator opted into self-targeting.
func AllowSelf() bool {
	v := strings.TrimSpace(os.Getenv(AllowSelfEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// IsSelf reports whether ip belongs to this machine: an interface address, or
// any address inside a network this machine is attached to.
//
// This is what stops the "fake DNS record" trick: a target resolves to the
// console's own bridge address, the agent scans it, and the engagement turns
// into self-attack. The check is deliberately about the machine, not about
// RFC1918 in general — a private target in someone else's network is a normal
// pentest target.
func IsSelf(ip net.IP) bool {
	if ip == nil || AllowSelf() {
		return false
	}
	addrs, nets := loadLocal()
	candidate := ip
	if v4 := ip.To4(); v4 != nil {
		candidate = v4
	}
	for _, a := range addrs {
		if a.Equal(candidate) {
			return true
		}
	}
	for _, n := range nets {
		if n.Contains(candidate) {
			return true
		}
	}
	return false
}

// IsSelfHost is IsSelf for a host that may be an IP literal or a name. Names are
// resolved through the system resolver; resolution errors are not self.
func IsSelfHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsSelf(ip)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return false
	}
	for _, ip := range ips {
		if IsSelf(ip) {
			return true
		}
	}
	return false
}
