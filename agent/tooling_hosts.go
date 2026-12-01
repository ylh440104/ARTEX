package agent

import (
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// ToolingHostsEnv lists hosts the sandbox may reach for its own toolchain
// (package registries, mirrors). It is deliberately separate from the target
// scope: installing a tool must not require widening what may be attacked, and
// a target must never be silently added to it.
const ToolingHostsEnv = "ARTEX_TOOLING_HOSTS"

type toolingCache struct {
	sync.Mutex
	at    time.Time
	hosts []string
}

var tooling cachedTooling

type cachedTooling struct{ c toolingCache }

// ToolingHosts returns the resolved IPs for the configured tooling hosts.
// Entries may be hostnames or IP/CIDR literals. DNS failures are skipped.
func ToolingHosts() []string {
	raw := strings.TrimSpace(os.Getenv(ToolingHostsEnv))
	if raw == "" {
		return nil
	}

	tooling.c.Lock()
	defer tooling.c.Unlock()
	if time.Since(tooling.c.at) < 5*time.Minute {
		return tooling.c.hosts
	}

	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if net.ParseIP(entry) != nil || strings.Contains(entry, "/") {
			add(entry)
			continue
		}
		if ips, err := net.LookupIP(entry); err == nil {
			for _, ip := range ips {
				add(ip.String())
			}
		}
	}
	tooling.c.hosts, tooling.c.at = out, time.Now()
	return out
}
