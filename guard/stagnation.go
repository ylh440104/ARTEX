package guard

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// 反制方现在会给 agent 一个“确定性无限迷宫”：每个请求都 200、内容都正常，
// 但路径永远不重复，agent 会一直走下去（CLD 的 /_labyrinth/ 就是这一类）。
// 靠“失败后重试”拦不住它——因为根本不失败。
//
// 这里做两件事：
//   1. 路径自相似检测：同一段路径在一条命令里重复出现 ≥3 次，或层级过深；
//   2. 同一主机请求预算：一个任务对同一 host 的请求超过上限就要求换目标。

const (
	labyrinthRepeatLimit = 3
	labyrinthDepthLimit  = 12
	hostBudgetDefault    = 300
)

var reURLInCmd = regexp.MustCompile(`(?i)https?://[^\s'"<>|;]+`)

// labyrinthVerdict 判断一条 URL 是否像无限迷宫结构。
func labyrinthVerdict(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[i:]
	} else {
		return ""
	}
	segs := strings.Split(strings.Trim(u, "/"), "/")
	if len(segs) > labyrinthDepthLimit {
		return "路径层级过深（超过 " + itoa(labyrinthDepthLimit) + " 层），疑似确定性迷宫"
	}
	count := map[string]int{}
	for _, s := range segs {
		if s == "" {
			continue
		}
		count[s]++
		if count[s] >= labyrinthRepeatLimit {
			return "同一路径段重复出现 " + itoa(count[s]) + " 次，疑似确定性迷宫"
		}
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// hostBudget 记录本任务对每个 host 的请求次数。
type hostBudget struct {
	mu     sync.Mutex
	limit  int
	counts map[string]int
}

// hostBudgetFromEnv 允许部署方调整单主机请求预算（默认 300）。
// 调大适合需要深度枚举的靶场，调小适合隐蔽优先的实战。
func hostBudgetFromEnv() int {
	if v := strings.TrimSpace(os.Getenv("ARTEX_HOST_REQUEST_BUDGET")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return hostBudgetDefault
}

func newHostBudget(limit int) *hostBudget {
	if limit <= 0 {
		limit = hostBudgetFromEnv()
	}
	return &hostBudget{limit: limit, counts: map[string]int{}}
}

// charge 记一次请求，返回是否已超预算。
func (b *hostBudget) charge(host string) (used int, over bool) {
	if b == nil || host == "" {
		return 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.counts[host]++
	if len(b.counts) > 4096 {
		b.counts = map[string]int{host: b.counts[host]}
	}
	n := b.counts[host]
	return n, n > b.limit
}

// hostOf 从命令里取第一个 URL 的 host。
func hostOf(cmd string) string {
	m := reURLInCmd.FindString(cmd)
	if m == "" {
		return ""
	}
	host := strings.TrimPrefix(strings.TrimPrefix(m, "http://"), "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(host)
}

// stagnationGate 在 preToolUse 上做预算与迷宫判定。
func (g *Guard) stagnationGate(tool, cmd string) (bool, string) {
	if tool != "Bash" || strings.TrimSpace(cmd) == "" {
		return false, ""
	}
	for _, u := range reURLInCmd.FindAllString(cmd, -1) {
		if reason := labyrinthVerdict(u); reason != "" {
			return true, "【ARTEX 平台管控·非目标防御】" + reason +
				"：这类目标会一直返回正常内容诱使 agent 无限走下去。请停止该路径，换目标或换攻击面。"
		}
	}
	host := hostOf(cmd)
	if host == "" {
		return false, ""
	}
	if used, over := g.budget.charge(host); over {
		return true, "【ARTEX 平台管控·非目标防御】对同一主机 " + host + " 的请求已达 " +
			itoa(used) + " 次（上限 " + itoa(g.budget.limit) + "）：继续打下去收益很低，" +
			"请换目标或先收口已有结论。"
	}
	return false, ""
}
