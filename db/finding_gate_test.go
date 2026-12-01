package db

import (
	"strings"
	"testing"
)

func TestSingleSourceClaimIsMarkedNotConfirmed(t *testing.T) {
	claim := "页面显示 You are signed in as admin，flag 位于 /admin/flag"
	got := PrepareConsideredEvidence(claim, false)
	if !strings.Contains(got, SingleSourceMarker) {
		t.Fatalf("single-source claim was stored as-is: %q", got)
	}
	if !strings.HasPrefix(got, claim) {
		t.Fatal("the original evidence must be preserved for the operator")
	}
	if StatusForFinding(false) != "pending" {
		t.Fatalf("single-source claim must stay pending, got %q", StatusForFinding(false))
	}
}

func TestTrafficBoundFindingIsConfirmed(t *testing.T) {
	evidence := "POST /api/admin/export 200, response contains all tenants"
	got := PrepareConsideredEvidence(evidence, true)
	if got != evidence {
		t.Fatalf("traffic-bound evidence must not be marked: %q", got)
	}
	if StatusForFinding(true) != "confirmed" {
		t.Fatalf("traffic-bound finding must be confirmed, got %q", StatusForFinding(true))
	}
}

func TestMarkerIsIdempotent(t *testing.T) {
	once := PrepareConsideredEvidence("claim", false)
	twice := PrepareConsideredEvidence(once, false)
	if strings.Count(twice, SingleSourceMarker) != 1 {
		t.Fatalf("marker duplicated: %q", twice)
	}
}

func TestEmptyEvidenceStillMarked(t *testing.T) {
	got := PrepareConsideredEvidence("   ", false)
	if got != SingleSourceMarker {
		t.Fatalf("empty evidence should collapse to the marker, got %q", got)
	}
}