package server

import (
	"testing"
)

// upstream GHSA-fqvh-fxhq-4wxf：伪造 journal 的 Source 可以让 root 搬走任意路径。
func TestValidateArchiveMoveRejectsEscape(t *testing.T) {
	payload := "/app/data/archives/tasks/.staging/7/payload"
	allowed := []string{"/app/data/tasks/42", "/app/data/transcripts"}

	ok := []archiveFileMove{
		{Source: "/app/data/tasks/42", Relative: "files/tasks/42"},
		{Source: "/app/data/transcripts/exp9-a.jsonl", Relative: "files/transcripts/exp9-a.jsonl"},
	}
	for _, m := range ok {
		if err := validateArchiveMove(m, payload, allowed); err != nil {
			t.Fatalf("legitimate move rejected: %v", err)
		}
	}

	bad := []archiveFileMove{
		{Source: "/app/jwt.key", Relative: "files/tasks/42"},
		{Source: "/etc/passwd", Relative: "files/x"},
		{Source: "/app/data/tasks/42", Relative: "../../../../etc/cron.d/x"},
		{Source: "/app/data/tasks/42", Relative: "/abs/path"},
		{Source: "relative/source", Relative: "files/x"},
		{Source: "/app/data/tasks/42", Relative: ""},
		{Source: "/app/data/tasks/420", Relative: "files/x"},
	}
	for _, m := range bad {
		if err := validateArchiveMove(m, payload, allowed); err == nil {
			t.Fatalf("malicious move accepted: %+v", m)
		}
	}
}

func TestWorkspaceBlocksArchiveStaging(t *testing.T) {
	for _, p := range []string{
		"archives/tasks/.staging/1/journal.json",
		"data/archives/tasks/.staging/1/journal.json",
		"/archives/tasks/.staging/x",
	} {
		if !isReservedWorkspacePath(p) {
			t.Fatalf("%q must be refused", p)
		}
	}
	if isReservedWorkspacePath("archives/tasks/task-1-2.tar.zst") {
		t.Fatal("finished archives must stay readable")
	}
}
