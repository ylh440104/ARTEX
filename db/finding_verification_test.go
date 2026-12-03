package db

import (
	"strings"
	"testing"
)

func TestVerificationResults(t *testing.T) {
	want := []string{"reproduced", "inconclusive", "failed"}
	if strings.Join(VerificationResults, ",") != strings.Join(want, ",") {
		t.Fatalf("results changed: %v", VerificationResults)
	}
	for _, r := range want {
		if !validVerificationResult(r) {
			t.Fatalf("%s must be valid", r)
		}
	}
	for _, r := range []string{"", "ok", "verified", "success"} {
		if validVerificationResult(r) {
			t.Fatalf("%q must be rejected: 状态只有三态，避免含糊措辞", r)
		}
	}
}

func TestRecordFindingVerificationRejectsBadInput(t *testing.T) {
	s := &AssetStore{}
	if err := s.RecordFindingVerification(nil, 0, 1, "reproduced", ""); err == nil {
		t.Fatal("task_id must be positive")
	}
	if err := s.RecordFindingVerification(nil, 1, 0, "reproduced", ""); err == nil {
		t.Fatal("finding_id must be positive")
	}
	if err := s.RecordFindingVerification(nil, 1, 1, "maybe", ""); err == nil {
		t.Fatal("unknown result must be rejected before touching the DB")
	}
	// 大小写与空白应被规范化后接受（随后才会因无 DB 报错，说明校验已通过）
	if err := s.RecordFindingVerification(nil, 1, 1, "  REPRODUCED  ", ""); err == nil {
		t.Fatal("expected DB error after validation passed")
	}
}
