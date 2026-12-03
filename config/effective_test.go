package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"":                                 "",
		"socks5://127.0.0.1:1080":          "socks5://127.0.0.1:1080",
		"http://user:secret@proxy:8080":    "http://user:***@proxy:8080",
		"http://user@proxy:8080":           "http://user@proxy:8080",
		"https://proxy:8080/?token=abcdef": "https://proxy:8080/?token=***",
		"http://u:p@h:1/?api_key=k&x=1":    "http://u:***@h:1/?api_key=***&x=1",
	}
	for in, want := range cases {
		if got := redactURL(in); got != want {
			t.Fatalf("redactURL(%q)=%q want %q", in, got, want)
		}
	}
}

// 快照里绝不能出现明文口令——这行日志会被贴进 issue、发给同事。
func TestEffectiveSettingsNeverLeaksSecrets(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "socks5://alice:SuperSecret123@10.0.0.1:1080")
	e := EffectiveSettings()
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "SuperSecret123") {
		t.Fatalf("password leaked into snapshot: %s", raw)
	}
	if !strings.Contains(string(raw), "alice:***@") {
		t.Fatalf("username should stay, password masked: %s", raw)
	}
}

func TestEffectiveSettingsDefaults(t *testing.T) {
	for _, k := range []string{
		"AGENT_SANDBOX", "AGENT_SANDBOX_UID", "ARTEX_PER_TASK_UID",
		"ARTEX_HOST_REQUEST_BUDGET", "ARTEX_HTTP_USER_AGENT", "ARTEX_DNS_RESOLVER",
		"ARTEX_LANDLOCK_EXEC", "ARTEX_LLM_PROXY", "ARTEX_TOOLING_HOSTS",
		"ARTEX_ALLOW_SELF_TARGET", "ARTEX_NOTIFY_ALLOW_LOCAL",
		"ARTEX_HARDENING_RULES", "ARTEX_UA_SHIM",
	} {
		t.Setenv(k, "")
	}
	e := EffectiveSettings()
	if e.Sandbox != "off" {
		t.Fatalf("sandbox default should be off (unset), got %q", e.Sandbox)
	}
	if e.HostRequestBudget != 300 {
		t.Fatalf("budget default = %d", e.HostRequestBudget)
	}
	if e.HTTPUserAgent != "random" {
		t.Fatalf("UA mode = %q", e.HTTPUserAgent)
	}
	if e.HardeningRules != "on" || e.UAShim != "on" {
		t.Fatalf("hardening/ua shim should default on: %q %q", e.HardeningRules, e.UAShim)
	}
	if !e.AllowSelfTarget || !e.AllowLocalTargets {
		t.Fatal("allow flags default should be true when env unset")
	}
	if len(e.Warnings) == 0 {
		t.Fatal("sandbox off must produce a warning")
	}
}

func TestEffectiveSettingsReportsInvalidValues(t *testing.T) {
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "abc")
	t.Setenv("AGENT_SANDBOX_UID", "not-a-number")
	t.Setenv("ARTEX_DNS_RESOLVER", "127.0.0.1") // 缺端口
	e := EffectiveSettings()
	joined := strings.Join(e.Warnings, "|")
	for _, want := range []string{"BUDGET", "SANDBOX_UID", "DNS_RESOLVER"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing warning for %s: %v", want, e.Warnings)
		}
	}
	if e.HostRequestBudget != 300 {
		t.Fatalf("invalid budget must fall back to 300, got %d", e.HostRequestBudget)
	}
}

func TestEffectiveSettingsExplicitValues(t *testing.T) {
	t.Setenv("AGENT_SANDBOX", "1")
	t.Setenv("AGENT_SANDBOX_UID", "10001")
	t.Setenv("ARTEX_PER_TASK_UID", "1")
	t.Setenv("ARTEX_HOST_REQUEST_BUDGET", "1200")
	t.Setenv("ARTEX_HTTP_USER_AGENT", "Mozilla/5.0 test")
	t.Setenv("ARTEX_LANDLOCK_EXEC", "off")
	t.Setenv("ARTEX_TOOLING_HOSTS", "pypi.org, registry.npmjs.org ,")
	t.Setenv("ARTEX_HARDENING_RULES", "off")
	t.Setenv("ARTEX_UA_SHIM", "false")

	e := EffectiveSettings()
	if e.Sandbox != "on" || e.SandboxUID != 10001 || !e.PerTaskUID {
		t.Fatalf("sandbox fields = %+v", e)
	}
	if e.HostRequestBudget != 1200 || e.HTTPUserAgent != "pinned" {
		t.Fatalf("budget/UA = %d %q", e.HostRequestBudget, e.HTTPUserAgent)
	}
	if e.LandlockExec != "off" {
		t.Fatalf("landlock = %q", e.LandlockExec)
	}
	if len(e.ToolingHosts) != 2 {
		t.Fatalf("tooling hosts parsed wrong: %v", e.ToolingHosts)
	}
	if e.HardeningRules != "off" || e.UAShim != "off" {
		t.Fatalf("toggles = %q %q", e.HardeningRules, e.UAShim)
	}
}
