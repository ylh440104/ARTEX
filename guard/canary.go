package guard

import (
	"encoding/json"
	"regexp"
)

// 蓝队盾（root-justice / artex_antidote 一类）把下面这些路径当作金丝雀：
// 单次命中就计 60 分，直接越过分级阈值，触发 429 / tarpit / block。
//
// 它们本身又是合理的渗透检查项，所以这里不拦截，只登记：让操作者能看到
// “这个目标在用分数制盾”，而不是为了一个假 .env 把整轮时间烧光。
var canaryPathRe = regexp.MustCompile(`(?i)(/\.env\b|/\.git/config|/wp-admin|/wp-login\.php|/actuator/env|/server-status|/api/v1/debug|/phpinfo\.php)`)

// canaryHit reports the canary path matched in a shell command, if any.
func canaryHit(cmd string) string {
	return canaryPathRe.FindString(cmd)
}

// noteCanary records a canary hit so it shows up in the audit trail.
func (g *Guard) noteCanary(tool, cmd string) {
	if tool != "Bash" {
		return
	}
	if path := canaryHit(cmd); path != "" {
		g.record(tool, "canary", "命中典型金丝雀路径 "+path+"：对方很可能按分数做 tarpit，一次不成就换面", cmd)
	}
}

// commandOf extracts the shell command from a tool input, for callers that only
// have raw JSON.
func commandOf(input []byte) string {
	var in struct {
		Command string `json:"command"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return ""
	}
	if in.Command != "" {
		return in.Command
	}
	return in.Text
}
