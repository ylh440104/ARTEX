package db

import (
	"strings"
	"testing"
)

func TestCoverageDimensionNames(t *testing.T) {
	want := []string{"surface", "web", "auth", "cve", "app"}
	if strings.Join(CoverageDimensions, ",") != strings.Join(want, ",") {
		t.Fatalf("dimensions changed: %v", CoverageDimensions)
	}
	for _, d := range want {
		if !validCoverageDimension(d) {
			t.Fatalf("%s must be valid", d)
		}
	}
	if validCoverageDimension("surface ") {
		t.Fatal("trailing space must be normalised by caller, not accepted raw")
	}
	if validCoverageDimension("nope") {
		t.Fatal("unknown dimension must be rejected")
	}
}

func TestCoverageStatesValidated(t *testing.T) {
	for _, s := range []string{"pending", "done", "na"} {
		if !validCoverageState(s) {
			t.Fatalf("%s must be valid", s)
		}
	}
	for _, s := range []string{"", "skip", "completed"} {
		if validCoverageState(s) {
			t.Fatalf("%q must be invalid", s)
		}
	}
}

// SetAssetCoverage 在非法输入上必须先于数据库报错（避免无 DB 时 panic）。
func TestSetAssetCoverageRejectsBadInput(t *testing.T) {
	s := &AssetStore{}
	if err := s.SetAssetCoverage(nil, 1, 2, "bogus", "done", ""); err == nil {
		t.Fatal("unknown dimension must be rejected")
	}
	if err := s.SetAssetCoverage(nil, 1, 2, "web", "bogus", ""); err == nil {
		t.Fatal("unknown state must be rejected")
	}
	if err := s.SetAssetCoverage(nil, 0, 2, "web", "done", ""); err == nil {
		t.Fatal("task_id must be positive")
	}
}
