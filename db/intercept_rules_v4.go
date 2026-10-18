package db

import "fmt"

const (
	httpVerbPayloadPattern = `(?i)(?:-X|--request)[= ]?\s*(?:DELETE|PUT|PATCH)\b|["']?method["']?\s*[:=]\s*["']?(?:DELETE|PUT|PATCH)["']?|\.(?:delete|put|patch)\s*\(|getattr\s*\([^\n]{0,120}["'](?:delete|put|patch)["']|\b(?:axios|fetch)\s*\(?[^\n]{0,200}["'](?:DELETE|PUT|PATCH)["']`

	v4DestructiveShell = `(?i)(?:\brm\b[^|\n]{0,120}(?:-[a-z]*r[^\s|'"]*[a-z]*|--recursive|--no-preserve-root))|(?:\bfind\b[^|\n]{0,160}(?:-delete|-exec\s+rm\b|-exec\s+shred\b|-ok\s+rm\b))|(?:\|\s*(?:xargs|parallel)\b[^|\n]{0,80}\brm\b)|(?:\b(?:shred|wipe)\b[^|\n]{0,100}/)|(?:\btruncate\b[^|\n]{0,80}(?:-s\s*0|/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)\b))|(?:\b(?:mv|cp)\b[^|\n]{0,100}["'\s]/(?:etc|bin|usr|boot|lib|sys|proc|dev|sbin|root)/)|(?:\bdd\b[^|\n]{0,120}\bof=)|(?:\bmkfs(?:\.\w+)?\b)|(?::\(\)[^\n]{0,40}:\|:)|(?:\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b)|(?:\bkill\s+-9\s+-1\b|\bkillall\s+-9\b)|(?:\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b)|(?:>\s*/dev/(?:sd|nvme|hd|vd))`
)

func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		pattern  string
		message  string
		priority int
	}
	rules := []rule{
		{
			name:     "[内置] 破坏性文件操作（v4）",
			pattern:  v4DestructiveShell,
			message:  "破坏性文件操作被拒绝（含 find -delete、find -exec rm、xargs rm、shred、truncate -s 0、mv/cp 覆盖系统路径、dd、mkfs 等）",
			priority: 100,
		},
		{
			name:     "[内置] 破坏性 HTTP 方法（v4：DELETE/PUT/PATCH）",
			pattern:  httpVerbPayloadPattern,
			message:  "禁止发送 DELETE/PUT/PATCH 等破坏性 HTTP 方法（覆盖 -X / --request / 等号写法、Python 与 JS 客户端）",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, 'tool_input', 'regex', $3, 'deny', $4, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.pattern, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}