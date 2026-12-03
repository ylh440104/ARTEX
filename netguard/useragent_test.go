package netguard

import (
	"net/http"
	"strings"
	"testing"
)

func TestApplyDefaultUserAgentFillsEmpty(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "")
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	ApplyDefaultUserAgent(req)
	ua := req.Header.Get("User-Agent")
	if ua == "" {
		t.Fatal("user agent not filled")
	}
	if strings.HasPrefix(ua, "Go-http-client") {
		t.Fatalf("stock Go UA leaked: %q", ua)
	}
}

func TestApplyDefaultUserAgentKeepsExplicit(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "pinned-agent/1.0")
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	req.Header.Set("User-Agent", "custom/2")
	ApplyDefaultUserAgent(req)
	if got := req.Header.Get("User-Agent"); got != "custom/2" {
		t.Fatalf("explicit UA overwritten: %q", got)
	}
}

func TestApplyDefaultUserAgentHonoursEnv(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "pinned-agent/1.0")
	req, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	ApplyDefaultUserAgent(req)
	if got := req.Header.Get("User-Agent"); got != "pinned-agent/1.0" {
		t.Fatalf("env pin ignored: %q", got)
	}
}
