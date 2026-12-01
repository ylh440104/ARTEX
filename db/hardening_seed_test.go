package db

import (
	"os"
	"strings"
	"testing"
)

// The embedded copy must stay byte-identical to the file operators read and
// apply by hand, otherwise the two paths can drift silently.
func TestHardeningRulesEmbeddedMatchSource(t *testing.T) {
	raw, err := os.ReadFile("../hardening/intercept-rules.sql")
	if err != nil {
		t.Fatalf("read source rules: %v", err)
	}
	if strings.TrimSpace(string(raw)) != strings.TrimSpace(hardeningRulesSQL) {
		t.Fatal("db/hardening_rules.sql drifted from hardening/intercept-rules.sql")
	}
}

// A missing row would silently weaken the gate, so pin the count.
func TestHardeningRulesCount(t *testing.T) {
	if got := strings.Count(hardeningRulesSQL, "('[hardening]"); got != 5 {
		t.Fatalf("expected 5 hardening rules, got %d", got)
	}
}
