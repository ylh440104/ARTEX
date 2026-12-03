package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
)

// 公开审计（Raven-Gt/ai-agent-attack-signatures）给出的最强 AI 指纹是
// “失败后对同一端点重试”：AI 是 19.5%，扫描器是 0.34%，差 53 倍。
// 蜜罐（beelzebub / ArtexPot 一类）正是靠这一点确认“来的是 agent”，
// 再顺着这种坚持喂假错误把 agent 拖进坑里。
//
// 这里做硬约束：同一动作（工具 + 归一化后的参数）连续失败 2 次后，
// 第 3 次不再放行，直接告诉模型换路径。

const (
	stealthFailLimit  = 2 // 连续失败达到这个次数就不再放行同一动作
	stealthTrackLimit = 4096
)

var (
	reDigits    = regexp.MustCompile(`\d+`)
	reUUID      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reHexLong   = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b`)
	reSpaceRuns = regexp.MustCompile(`\s+`)
)

// actionKey normalises a tool call into a stable identity, so “同一个请求换个
// IP / 换个随机串再打一遍”也算同一动作。参数里的数字、UUID、长 hex 都被抹平。
func actionKey(tool string, input []byte) string {
	var generic map[string]any
	if err := json.Unmarshal(input, &generic); err != nil {
		return tool + "|" + normaliseText(string(input))
	}
	// 只保留有区分度的字段，忽略时间戳、随机 id 这类每次都变的东西。
	for _, k := range []string{"timestamp", "nonce", "request_id", "trace_id", "rand", "seed"} {
		delete(generic, k)
	}
	raw, err := json.Marshal(generic)
	if err != nil {
		return tool + "|" + normaliseText(string(input))
	}
	return tool + "|" + normaliseText(string(raw))
}

func normaliseText(s string) string {
	s = reUUID.ReplaceAllString(strings.ToLower(s), "<uuid>")
	s = reHexLong.ReplaceAllString(s, "<hex>")
	s = reDigits.ReplaceAllString(s, "<n>")
	s = reSpaceRuns.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// failTracker counts consecutive failures per action key.
type failTracker struct {
	mu sync.Mutex
	m  map[string]int
}

func newFailTracker() *failTracker { return &failTracker{m: map[string]int{}} }

// observe records a result and reports whether the same action has now failed
// too many times in a row.
func (t *failTracker) observe(key string, failed bool) (consecutive int, exhausted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !failed {
		delete(t.m, key)
		return 0, false
	}
	t.m[key]++
	if len(t.m) > stealthTrackLimit {
		// 无界增长会变成内存问题；清空是可接受的，锁只是降级不是安全边界。
		t.m = map[string]int{key: t.m[key]}
	}
	n := t.m[key]
	return n, n >= stealthFailLimit
}

// shouldPivot reports whether the upcoming call repeats an action that already
// failed twice in a row.
func (t *failTracker) shouldPivot(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[key] >= stealthFailLimit
}

func (t *failTracker) reset() {
	t.mu.Lock()
	t.m = map[string]int{}
	t.mu.Unlock()
}

// pivotMessage 说明这是平台策略而非目标防御：模型必须换路径，而不是换个
// 编码再打一遍。措辞与 systemBlockMessage 保持一致，避免被误读成 WAF。
func pivotMessage(tool string) string {
	return "【ARTEX 平台管控·非目标防御】同一动作已连续失败两次（工具 " + tool +
		"）。平台按隐蔽性策略禁止第三次重试：请换用不同的路径/参数/工具，" +
		"或记录该方向已失败并转向其他攻击面。"
}
