package executor

import (
	"strings"
	"testing"
)

func existsTrue(string) bool  { return true }
func existsFalse(string) bool { return false }

func TestResolveLandlockExec(t *testing.T) {
	cases := []struct {
		name   string
		env    string
		exists func(string) bool
		abi    int
		want   string
	}{
		{"explicit off", "off", existsTrue, 5, ""},
		{"explicit zero", "0", existsTrue, 5, ""},
		{"explicit false", "false", existsTrue, 5, ""},
		{"auto, binary present, kernel ok", "", existsTrue, 5, DefaultSandboxExecPath},
		{"auto spelled out", "auto", existsTrue, 3, DefaultSandboxExecPath},
		{"auto, kernel too old", "", existsTrue, 0, ""},
		{"auto, binary missing", "", existsFalse, 5, ""},
		{"auto, both missing", "", existsFalse, 0, ""},
		{"custom path bypasses probe", "/opt/ll", existsFalse, 0, "/opt/ll"},
		{"whitespace trimmed", "  AUTO  ", existsTrue, 2, DefaultSandboxExecPath},
	}
	for _, tc := range cases {
		if got := ResolveLandlockExec(tc.env, tc.exists, tc.abi); got != tc.want {
			t.Fatalf("%s: env=%q abi=%d → %q want %q", tc.name, tc.env, tc.abi, got, tc.want)
		}
	}
}

// 显式路径不能被静默改成空值：那是运维的明确选择。
func TestResolveLandlockExplicitPathNeverSilentlyDropped(t *testing.T) {
	got := ResolveLandlockExec("/usr/local/bin/custom-exec", existsFalse, 0)
	if got == "" {
		t.Fatal("explicit path must be kept even when kernel/probe says unsupported")
	}
	if !strings.Contains(got, "custom-exec") {
		t.Fatalf("unexpected path: %q", got)
	}
}
