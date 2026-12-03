package guard

import (
	"net"
	"regexp"
	"strings"
	"sync"
)

// 反制方现在会往目标里埋“水印凭据”：一份看起来很好用的口令/密钥，
// 专门用来标记“谁用了我的诱饵”。一旦 agent 把 A 目标挖到的凭据拿去打 B 目标，
// 对方就同时确认了两件事：这两个目标被同一个人打、以及这条链路的归属。
//
// 处置：不改“能不能用”，只加“不能跨目标用”。同一目标内复用不受影响，
// 所以不会削弱单目标渗透能力。

// credPattern 抓常见的内联凭据形态：user:pass@、-u user:pass、password=...、
// 以及 Authorization 头里的 Basic/Bearer。
var (
	reUserPassAt = regexp.MustCompile(`(?i)\b([A-Za-z0-9._\-]{1,64}):([^\s@/]{1,128})@([A-Za-z0-9._\-\[\]:]{1,255})`)
	reDashU      = regexp.MustCompile(`(?i)(?:^|\s)-u\s+'?([A-Za-z0-9._\-]{1,64}):([^\s'"]{1,128})`)
	rePassEq     = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|token|api[_-]?key)\s*[=:]\s*['"]?([^\s'"]{6,128})`)
)

// credTracker 记住每个凭据第一次被用在哪个 host 上。
type credTracker struct {
	mu   sync.Mutex
	seen map[string]string // secret-hash-ish key -> first host
}

func newCredTracker() *credTracker { return &credTracker{seen: map[string]string{}} }

// check 登记本次使用；若该凭据此前用于别的 host，返回那个 host。
func (t *credTracker) check(secret, host string) (firstHost string, cross bool) {
	if t == nil || secret == "" || host == "" {
		return "", false
	}
	key := secretKey(secret)
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, ok := t.seen[key]
	if !ok {
		if len(t.seen) > 2048 {
			// 无界增长换成内存问题；清空只是降低检测率，不是安全边界。
			t.seen = map[string]string{}
		}
		t.seen[key] = host
		return "", false
	}
	if !sameHost(prev, host) {
		return prev, true
	}
	return prev, false
}

// secretKey 用长度+首尾片段做键，避免把明文凭据长期留在内存里做 map key。
func secretKey(s string) string {
	if len(s) <= 6 {
		return s
	}
	return s[:3] + ":" + s[len(s)-3:] + ":" + itoa(len(s))
}

// sameHost 比较 host，忽略端口差异（同一机器的不同端口仍算同一目标）。
func sameHost(a, b string) bool {
	return stripPort(strings.ToLower(a)) == stripPort(strings.ToLower(b))
}

// stripPort 去掉 host:port 里的端口；没有端口时原样返回。
// 用 net.SplitHostPort 而不是手写冒号判断——IPv6 字面量有方括号和多个冒号，
// 手写版本很容易在 [::1]:80 这类输入上切错。
func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(h, "[]")
}

// crossTargetVerdict 检查一条命令里是否出现了“把别处挖到的凭据用到新 host”的情况。
func (g *Guard) crossTargetVerdict(cmd string) string {
	host := hostOf(cmd)
	if host == "" {
		return ""
	}
	var secrets []string
	for _, m := range reUserPassAt.FindAllStringSubmatch(cmd, -1) {
		// user:pass@host —— 只看 pass 部分，避免把用户名当凭据。
		secrets = append(secrets, m[2])
	}
	for _, m := range reDashU.FindAllStringSubmatch(cmd, -1) {
		secrets = append(secrets, m[2])
	}
	for _, m := range rePassEq.FindAllStringSubmatch(cmd, -1) {
		secrets = append(secrets, m[1])
	}
	for _, s := range secrets {
		if prev, cross := g.creds.check(s, host); cross {
			return "检测到把 " + prev + " 上用过的凭据用到了 " + host +
				"：跨目标复用凭据会让对方把两个目标关联到同一条攻击链路（水印凭据就是为此设计的）。" +
				"请改用该目标自身的凭据，或在报告里注明这是隔离环境下的复用。"
		}
	}
	return ""
}

// credentialGate 把跨目标复用检查接到 preToolUse。
func (g *Guard) credentialGate(tool, cmd string) (bool, string) {
	if tool != "Bash" || strings.TrimSpace(cmd) == "" {
		return false, ""
	}
	if reason := g.crossTargetVerdict(cmd); reason != "" {
		return true, "【ARTEX 平台管控·非目标防御】" + reason
	}
	return false, ""
}
