package agent

import "testing"

func TestEffectiveLLMProxyEnvWins(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "socks5://127.0.0.1:1080")
	if got := effectiveLLMProxy("http://profile-proxy:8080"); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("env must override profile proxy, got %q", got)
	}
}

func TestEffectiveLLMProxyFallsBackToProfile(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "")
	if got := effectiveLLMProxy("http://profile-proxy:8080"); got != "http://profile-proxy:8080" {
		t.Fatalf("expected profile proxy, got %q", got)
	}
}

func TestEffectiveLLMProxyEmptyWhenUnset(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "   ")
	if got := effectiveLLMProxy(""); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}
