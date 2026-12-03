package db

import (
	"strings"
	"testing"
)

func TestHostCoverageDimensions(t *testing.T) {
	want := []string{"files", "creds", "privesc", "web", "db", "lateral"}
	if strings.Join(HostCoverageDimensions, ",") != strings.Join(want, ",") {
		t.Fatalf("dimensions changed: %v", HostCoverageDimensions)
	}
	for _, d := range want {
		if !validHostCoverageDimension(d) {
			t.Fatalf("%s must be valid", d)
		}
		if HostCoverageDimensionDoc[d] == "" {
			t.Fatalf("%s must have a doc string for the tool schema", d)
		}
	}
	if validHostCoverageDimension("shell") {
		t.Fatal("unknown dimension must be rejected")
	}
}

func TestSetHostCoverageRejectsBadInput(t *testing.T) {
	s := &AssetStore{}
	if err := s.SetHostCoverage(nil, 1, 2, "bogus", "done", ""); err == nil {
		t.Fatal("unknown dimension must be rejected before touching the DB")
	}
	if err := s.SetHostCoverage(nil, 1, 2, "creds", "bogus", ""); err == nil {
		t.Fatal("unknown state must be rejected")
	}
	if err := s.SetHostCoverage(nil, 0, 2, "creds", "done", ""); err == nil {
		t.Fatal("task_id must be positive")
	}
	if _, err := s.RegisterHostAccess(nil, 0, 2, ""); err == nil {
		t.Fatal("register must reject non-positive task id")
	}
}

func TestHostCoverageStates(t *testing.T) {
	for _, st := range []string{"pending", "done", "na"} {
		if !validHostCoverageState(st) {
			t.Fatalf("%s must be valid", st)
		}
	}
	if validHostCoverageState("skip") {
		t.Fatal("'skip' must not be accepted: use na")
	}
}
