package executor

import (
	"strings"
	"testing"

	"github.com/ylh440104/ARTEX/policy"
)

// 允许清单的解析/校验已经统一到 policy 包，这里只验证执行器拿到的形态：
// 必须是可直接拼进 iptables 的前缀，注入内容一律被丢弃。
func TestEgressAllowlistIsSafeForIptables(t *testing.T) {
	set := policy.Parse([]string{
		"203.0.113.10",
		" 203.0.113.10 ",
		"198.51.100.0/24",
		"evil; rm -rf /",
		"10.0.0.1 -j ACCEPT",
		"abc.example.com", // 域名由控制面解析，执行器只认地址
		"",
	})
	got := set.CIDRs()
	// 单 IP 规范化为 /32：iptables 同样接受，且语义不含糊。
	want := []string{"198.51.100.0/24", "203.0.113.10/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", got, want)
	}
	// 注入项必须出现在 rejected 里，而不是被静默“转义后使用”。
	if len(set.Rejected()) != 2 {
		t.Fatalf("rejected=%v", set.Rejected())
	}
}

func TestEgressGuardInstallsPolicy(t *testing.T) {
	var calls []string
	g := &egressGuard{
		uid: 10001,
		run: func(args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			return nil
		},
	}
	if err := g.Apply([]string{"203.0.113.10", "198.51.100.0/24"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{
		"--uid-owner 10001 -o lo -j ACCEPT",
		"--uid-owner 10001 -p udp --dport 53 -j ACCEPT",
		"--uid-owner 10001 -d 203.0.113.10/32 -j ACCEPT",
		"--uid-owner 10001 -d 198.51.100.0/24 -j ACCEPT",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing rule %q in:\n%s", want, joined)
		}
	}
	// The last rule must be the catch-all drop.
	last := calls[len(calls)-1]
	if !strings.HasSuffix(last, "--uid-owner 10001 -j DROP") {
		t.Fatalf("last rule is not a drop: %s", last)
	}
}

func TestEgressGuardCachesByPolicy(t *testing.T) {
	count := 0
	g := &egressGuard{uid: 10001, run: func(args ...string) error { count++; return nil }}
	if err := g.Apply([]string{"203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	first := count
	if err := g.Apply([]string{"203.0.113.10"}); err != nil {
		t.Fatal(err)
	}
	if count != first {
		t.Fatalf("policy reapplied without change: %d -> %d", first, count)
	}
	// A different policy must trigger a rebuild.
	if err := g.Apply([]string{"203.0.113.11"}); err != nil {
		t.Fatal(err)
	}
	if count == first {
		t.Fatal("changed policy did not rebuild the rules")
	}
}

func TestEgressGuardEmptyScopeDeniesAll(t *testing.T) {
	var calls []string
	g := &egressGuard{uid: 7, run: func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	}}
	if err := g.Apply(nil); err != nil {
		t.Fatal(err)
	}
	last := calls[len(calls)-1]
	if !strings.HasSuffix(last, "--uid-owner 7 -j DROP") {
		t.Fatalf("expected deny-all tail, got %s", last)
	}
	for _, c := range calls {
		if strings.Contains(c, "-d ") {
			t.Fatalf("empty scope produced an allow rule: %s", c)
		}
	}
}

func TestApplyFailsClosed(t *testing.T) {
	g := &egressGuard{uid: 7, run: func(args ...string) error { return errBoom }}
	if err := g.Apply([]string{"203.0.113.10"}); err == nil {
		t.Fatal("expected the guard to surface an iptables failure")
	}
}

var errBoom = &boomError{}

type boomError struct{}

func (e *boomError) Error() string { return "iptables unavailable" }
