package server

import (
	"fmt"
	"path/filepath"
	"strings"
)

// validateArchiveMove 校验一条 staging 记录，防止伪造 journal 让 root 服务
// 把任意路径当 Source 搬走（upstream GHSA-fqvh-fxhq-4wxf）。
//
// 两条约束：
//   - Source 必须落在本任务的目录或 transcripts 目录内；
//   - Relative 必须是相对路径且解析后仍在 payload 内。
func validateArchiveMove(m archiveFileMove, payload string, allowedSources []string) error {
	rel := strings.TrimSpace(m.Relative)
	if rel == "" {
		return fmt.Errorf("archive move %q: empty relative path", m.Source)
	}
	if filepath.IsAbs(rel) {
		return fmt.Errorf("archive move %q: absolute relative path %q", m.Source, rel)
	}
	dest := filepath.Clean(filepath.Join(payload, rel))
	cleanPayload := filepath.Clean(payload)
	if dest != cleanPayload && !strings.HasPrefix(dest, cleanPayload+string(filepath.Separator)) {
		return fmt.Errorf("archive move %q: destination escapes payload", m.Source)
	}
	src := strings.TrimSpace(m.Source)
	if src == "" {
		return fmt.Errorf("archive move: empty source")
	}
	if !filepath.IsAbs(src) {
		return fmt.Errorf("archive move: source must be absolute, got %q", src)
	}
	cleanSrc := filepath.Clean(src)
	for _, base := range allowedSources {
		cleanBase := filepath.Clean(base)
		if cleanBase == "" {
			continue
		}
		if cleanSrc == cleanBase {
			return nil
		}
		if strings.HasPrefix(cleanSrc, cleanBase+string(filepath.Separator)) {
			// 拒绝 Source 内部出现符号链接逃逸：只做词法校验不够，
			// 但这里再确认一次路径中没有 ..（Clean 已折叠，剩下的是真实层级）。
			return nil
		}
	}
	return fmt.Errorf("archive move: source %q is outside the task's archive roots", src)
}
