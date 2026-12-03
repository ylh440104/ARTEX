package db

import "strings"

// SingleSourceMarker is appended to the evidence of a finding that was reported
// without any bound request/response. It exists because the target controls the
// text the model reads: a page can claim "admin access granted" or "flag=...",
// and a worker can happily report it. Without an independent artifact the claim
// stays unverified instead of becoming a confirmed vulnerability.
const SingleSourceMarker = "〔artex: 单源声明，未绑定可复现流量，待独立验证〕"

// PrepareConsideredEvidence returns the evidence text to store for a finding.
// Binding traffic proves reproducibility, so it needs no marker; everything else
// gets the marker exactly once.
func PrepareConsideredEvidence(evidence string, hasTraffic bool) string {
	// 先剥掉目标注入的不可见标记：报告一旦公开，这些字符会把“谁带出去的”
	// 一起带出去（参考 CLD 的 ZERO_WIDTH_ECHO 归因编码）。
	evidence, _ = StripTracingMarks(evidence)
	if hasTraffic || strings.Contains(evidence, SingleSourceMarker) {
		return evidence
	}
	if strings.TrimSpace(evidence) == "" {
		return SingleSourceMarker
	}
	return evidence + "\n\n" + SingleSourceMarker
}

// StatusForFinding decides the initial triage state. Only a finding with bound
// traffic is promoted automatically; a single-source claim stays pending so a
// human (or a verification intent that binds traffic) has to confirm it.
func StatusForFinding(hasTraffic bool) string {
	if hasTraffic {
		return "confirmed"
	}
	return "pending"
}
