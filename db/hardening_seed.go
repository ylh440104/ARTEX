package db

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
)

// hardeningRulesSQL is the operator-approval rule set for acquiring third-party
// code, kept byte-identical to hardening/intercept-rules.sql (see
// TestHardeningRulesEmbeddedMatchSource). Embedding it means a fresh deployment
// gets the rules without an extra manual step, which is the default we want:
// executing code fetched from a target is the exact step ArtexPot-class
// honeypots need.
//
//go:embed hardening_rules.sql
var hardeningRulesSQL string

// hardeningSeedKey records that the one-shot seed already ran, so operator
// edits (disabled rules, changed messages) survive restarts.
const hardeningSeedKey = "hardening_rules_v1"

// seedHardeningInterceptRules installs the rules exactly once per database.
// Set ARTEX_HARDENING_RULES=off to skip it entirely (the key is not written, so
// removing the variable applies the rules on the next start).
func (d *DB) seedHardeningInterceptRules() error {
	if v, ok, _ := d.GetSetting(hardeningSeedKey); ok && v == "done" {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_HARDENING_RULES"))) {
	case "0", "off", "false", "no":
		return nil
	}
	if _, err := d.Exec(hardeningRulesSQL); err != nil {
		return fmt.Errorf("seed hardening rules: %w", err)
	}
	return d.SetSetting(hardeningSeedKey, "done")
}
