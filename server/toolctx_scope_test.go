package server

import "testing"

// 运行目录里的任务 id 是服务端生成、模型伪造不了的，用来做跨任务写入的作用域。
// upstream GHSA-ph8r-37v4-qqmq。
func TestTaskIDFromWorkingDir(t *testing.T) {
	cases := map[string]int64{
		"/app/data/tasks/42/main":    42,
		"/app/data/tasks/42/i7":      42,
		"/app/data/tasks/42":         42,
		"tasks/9/i1":                 9,
		"/app/data/sessions/5":       0,
		"/app/data/tasks/notanumber": 0,
		"/app/data/drafts/7/uploads": 0,
		"":                           0,
		"/app/data/tasks/42/../41/x": 41,
	}
	for dir, want := range cases {
		if got := taskIDFromWorkingDir(dir); got != want {
			t.Fatalf("taskIDFromWorkingDir(%q)=%d want %d", dir, got, want)
		}
	}
}

func TestWorkingDirOfNilSafe(t *testing.T) {
	if got := workingDirOf(nil); got != "" {
		t.Fatalf("nil ToolContext must yield empty dir, got %q", got)
	}
}
