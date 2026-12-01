package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// egressGuard applies the task's allowlist to the executor's own uid.
//
// The executor is the process that actually talks to targets, so the egress
// policy has to live here — the control plane's rules cover a uid that no
// longer runs anything. Rules are keyed on the executor's uid and rebuilt only
// when the allowlist changes, so a per-command call costs one hash.
type egressGuard struct {
	mu      sync.Mutex
	current string
	// run executes iptables; injectable for tests.
	run func(args ...string) error
	// uid whose traffic is filtered (the executor's own).
	uid int
}

func newEgressGuard() *egressGuard {
	return &egressGuard{
		run: func(args ...string) error {
			out, err := exec.Command("iptables", args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("iptables %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		},
		uid: os.Getuid(),
	}
}

// Apply makes the policy for allow the active one. An empty allow list means
// "no scope": loopback and DNS stay reachable, everything else is dropped —
// failing closed is the only safe default for an autonomous attacker.
func (g *egressGuard) Apply(allow []string) error {
	if g == nil {
		return nil
	}
	normalised := normaliseAllow(allow)
	key := hashList(normalised)

	g.mu.Lock()
	defer g.mu.Unlock()
	if key == g.current {
		return nil
	}
	if err := g.clearLocked(); err != nil {
		return err
	}
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(g.uid)}
	rules := [][]string{
		append(append([]string{}, owner...), "-o", "lo", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "udp", "--dport", "53", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "tcp", "--dport", "53", "-j", "ACCEPT"),
	}
	for _, target := range normalised {
		rules = append(rules, append(append([]string{}, owner...), "-d", target, "-j", "ACCEPT"))
	}
	rules = append(rules, append(append([]string{}, owner...), "-j", "DROP"))

	for _, r := range rules {
		if err := g.run(append([]string{"-w", "-A", "OUTPUT"}, r...)...); err != nil {
			return err
		}
	}
	g.current = key
	return nil
}

func (g *egressGuard) clearLocked() error {
	if g.current == "" {
		return nil
	}
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(g.uid)}
	patterns := [][]string{
		append(append([]string{}, owner...), "-o", "lo", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "udp", "--dport", "53", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-p", "tcp", "--dport", "53", "-j", "ACCEPT"),
		append(append([]string{}, owner...), "-j", "DROP"),
	}
	for _, p := range patterns {
		// Bounded: a runner that always succeeds (or a duplicated rule chain)
		// must not spin here forever.
		for i := 0; i < 64; i++ {
			if err := g.run(append([]string{"-w", "-D", "OUTPUT"}, p...)...); err != nil {
				break
			}
		}
	}
	g.current = ""
	return nil
}

// normaliseAllow keeps only entries that look like an address or CIDR and
// deduplicates them, so a scope list from the database cannot smuggle extra
// iptables arguments into the rule set.
func normaliseAllow(allow []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(allow))
	for _, raw := range allow {
		v := strings.TrimSpace(raw)
		if v == "" || strings.ContainsAny(v, " \t\n;|&$`'\"") {
			continue
		}
		// Only digits, hex, dots, colons and a single slash may appear in an
		// address/CIDR; anything else is dropped rather than passed to iptables.
		ok := true
		for _, r := range v {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' ||
				r == '.' || r == ':' || r == '/') {
				ok = false
				break
			}
		}
		if !ok || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func hashList(items []string) string {
	h := sha256.New()
	for _, v := range items {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
