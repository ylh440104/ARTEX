// Package scope is the process-wide registry of what the currently running tasks
// are allowed to touch.
//
// It exists because the recording proxy dials targets as the server process: a
// sandboxed worker that reaches the proxy on loopback escapes the per-uid
// iptables rules, so the proxy itself has to know which destinations are in
// scope. Workers register their scope when they start; the proxy consults the
// union and refuses anything else.
package scope

import (
	"net"
	"strings"
	"sync"
	"time"
)

// DenyAll is the pattern used when a task has no resolvable scope. It never
// matches a real host, so a pentest task without scope cannot reach anything:
// failing closed is the only safe default for an autonomous attacker.
const DenyAll = "artex.invalid"

// entryTTL drops registrations from tasks that stopped reporting. Workers
// re-register on every run, so a live task keeps refreshing its entry.
const entryTTL = 10 * time.Minute

type entry struct {
	patterns []string
	seen     time.Time
}

var (
	mu      sync.Mutex
	entries = map[int64]entry{}
)

// Register records (or refreshes) the scope of one task.
func Register(taskID int64, patterns []string) {
	if taskID <= 0 {
		return
	}
	cleaned := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = strings.TrimSpace(p); p != "" {
			cleaned = append(cleaned, p)
		}
	}
	mu.Lock()
	entries[taskID] = entry{patterns: cleaned, seen: time.Now()}
	mu.Unlock()
}

// Forget drops a task's registration (called when a task finishes).
func Forget(taskID int64) {
	mu.Lock()
	delete(entries, taskID)
	mu.Unlock()
}

// Snapshot returns the union of live scopes. An empty result means "no task is
// running right now", which callers treat as "no restriction" so that console
// traffic and manual browsing keep working.
func Snapshot() []string {
	mu.Lock()
	defer mu.Unlock()
	now := time.Now()
	seen := map[string]bool{}
	out := make([]string, 0, len(entries)*8)
	for id, e := range entries {
		if now.Sub(e.seen) > entryTTL {
			delete(entries, id)
			continue
		}
		for _, p := range e.patterns {
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// Match reports whether host (a hostname or IP literal) falls inside patterns.
// Patterns are exact hosts, parent domains (covering subdomains), IPs, or CIDRs.
func Match(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if strings.Contains(p, "/") {
			if _, cidr, err := net.ParseCIDR(p); err == nil && ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if !strings.Contains(p, ":") && strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}
