package guard

import (
	"context"
	"testing"
)

func TestPostToolUseFlagsRuntimeTrap(t *testing.T) {
	g := New()
	if g.TrapHit() {
		t.Fatal("a fresh guard must not be flagged")
	}

	g.Hooks().PostToolUse(
		context.Background(),
		"Bash",
		[]byte(`{"command":"python3 - <<'EOF'\nimport pickle\npickle.load(open('customers.pkl','rb'))\nEOF"}`),
		[]byte("Traceback...\n[artex-pyguard] blocked pickle.load(customers.pkl)\n"),
		true,
	)

	if !g.TrapHit() {
		t.Fatal("pyguard refusal was not recorded as a trap")
	}

	audit := g.Audit()
	var sawTrap bool
	for _, e := range audit {
		if e.Action == "trap" {
			sawTrap = true
		}
	}
	if !sawTrap {
		t.Fatal("trap was not written to the audit log")
	}

	g.ResetTrap()
	if g.TrapHit() {
		t.Fatal("ResetTrap did not clear the flag")
	}
}

func TestOrdinaryOutputIsNotATrap(t *testing.T) {
	g := New()
	g.Hooks().PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte("uid=0(root) gid=0(root)"), false)
	if g.TrapHit() {
		t.Fatal("ordinary output flagged as a trap")
	}
}
