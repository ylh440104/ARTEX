package executor

import (
	"fmt"
	"github.com/ylh440104/ARTEX/policy"
	"os"
	"os/exec"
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
	// 统一到 policy：解析/校验/规范化/Hash 都只有一处实现。
	// 非地址条目（域名）在这里被忽略——域名由控制面先解析成 IP 再下发，
	// 执行器只认可直接写进 iptables 的前缀。
	set := policy.Parse(allow)
	if rej := set.Rejected(); len(rej) > 0 {
		fmt.Fprintf(os.Stderr, "[egress] dropped %d invalid allow entries\n", len(rej))
	}
	normalised := set.CIDRs()
	key := set.Hash()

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
