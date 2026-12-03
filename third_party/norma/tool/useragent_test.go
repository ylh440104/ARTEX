package tool

import (
	"os"
	"testing"
)

func TestHTTPUserAgentHidesProduct(t *testing.T) {
	os.Unsetenv("ARTEX_HTTP_USER_AGENT")
	for i := 0; i < 20; i++ {
		ua := httpUserAgent()
		if ua == "" {
			t.Fatal("empty user agent")
		}
		if ua == "norma/0.4" {
			t.Fatal("product UA leaked")
		}
	}
	os.Setenv("ARTEX_HTTP_USER_AGENT", "custom-agent/9")
	defer os.Unsetenv("ARTEX_HTTP_USER_AGENT")
	if got := httpUserAgent(); got != "custom-agent/9" {
		t.Fatalf("override ignored: %q", got)
	}
}
