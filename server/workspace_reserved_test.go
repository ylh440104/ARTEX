package server

import "testing"

// 工作区里的这些目录属于平台内部数据（尤其 traffic/_ca 是 MITM CA 私钥），
// 文件 API 一律不得读写。upstream GHSA-m4h4-qcv8-x4c8。
func TestReservedWorkspacePath(t *testing.T) {
	blocked := []string{
		"traffic/_ca",
		"traffic/_ca/mitmproxy-ca.pem",
		"data/traffic/_ca/x",
		"/traffic/_ca/a.pem",
		"traffic/_blobs/ab",
		"traffic/_index/x.json",
		"traffic/../traffic/_ca/a",
	}
	for _, p := range blocked {
		if !isReservedWorkspacePath(p) {
			t.Fatalf("%q must be refused", p)
		}
	}
	allowed := []string{
		"traffic",
		"traffic/capture.json",
		"tasks/1/main/a.txt",
		"notes.md",
		"",
	}
	for _, p := range allowed {
		if isReservedWorkspacePath(p) {
			t.Fatalf("%q must stay accessible", p)
		}
	}
}
