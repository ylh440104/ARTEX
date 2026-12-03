package config

import (
	"encoding/json"
	"log"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// 这半年加的安全/隐蔽开关已经十几个，散在 guard、netguard、executor、sandbox
// 各自读环境变量。部署时没人能一眼回答“现在到底开了哪些”。
//
// EffectiveSettings 就是那张总表：启动时打一行 JSON，出问题时有据可查。
// 敏感值（代理里的口令）在这里脱敏，不允许原样落日志。

// Effective 是当前进程实际生效的安全/隐蔽配置快照。
type Effective struct {
	Sandbox           string   `json:"sandbox"` // "on" / "off"
	SandboxUID        int      `json:"sandbox_uid,omitempty"`
	PerTaskUID        bool     `json:"per_task_uid"`
	HostRequestBudget int      `json:"host_request_budget"`
	HTTPUserAgent     string   `json:"http_user_agent"` // "pinned" / "random"
	DNSResolver       string   `json:"dns_resolver,omitempty"`
	LandlockExec      string   `json:"landlock_exec,omitempty"` // 路径 / "off" / "unsupported"
	LLMProxy          string   `json:"llm_proxy,omitempty"`     // 已脱敏
	ToolingHosts      []string `json:"tooling_hosts,omitempty"`
	AllowSelfTarget   bool     `json:"allow_self_target"`
	AllowLocalTargets bool     `json:"allow_local_targets"`
	HardeningRules    string   `json:"hardening_rules"` // "on" / "off"
	UAShim            string   `json:"ua_shim"`         // "on" / "off"
	Warnings          []string `json:"warnings,omitempty"`
}

// envIsFalse 判断“开关类”环境变量是否被显式关闭。
func envIsFalse(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "off", "false", "no":
		return true
	}
	return false
}

// redactURL 把 user:pass@ 里的口令替换成 ***；解析失败时整体打码。
func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid)"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "***")
		}
	}
	// 查询串里也可能带 token
	if q := u.Query(); len(q) > 0 {
		for k := range q {
			switch strings.ToLower(k) {
			case "token", "key", "apikey", "api_key", "secret", "password":
				q.Set(k, "***")
			}
		}
		u.RawQuery = q.Encode()
	}
	// url.String() 会把 *** 百分号编码成 %2A%2A%2A：不是安全问题，但不该出现在日志里。
	return strings.ReplaceAll(u.String(), "%2A%2A%2A", "***")
}

// EffectiveSettings 汇总当前生效的开关，并给出可执行的警告。
func EffectiveSettings() Effective {
	var e Effective

	if os.Getenv("AGENT_SANDBOX") == "" || envIsFalse(os.Getenv("AGENT_SANDBOX")) {
		e.Sandbox = "off"
		e.Warnings = append(e.Warnings, "AGENT_SANDBOX 未开启：目标侧命令将以调用者身份运行")
	} else {
		e.Sandbox = "on"
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_SANDBOX_UID")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			e.SandboxUID = n
		} else {
			e.Warnings = append(e.Warnings, "AGENT_SANDBOX_UID 非法，已忽略")
		}
	}
	e.PerTaskUID = os.Getenv("ARTEX_PER_TASK_UID") == "1"

	// 预算：与 guard.hostBudgetFromEnv 保持同一套语义
	if v := strings.TrimSpace(os.Getenv("ARTEX_HOST_REQUEST_BUDGET")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			e.HostRequestBudget = n
		} else {
			e.Warnings = append(e.Warnings, "ARTEX_HOST_REQUEST_BUDGET 非法（需正整数），已退回默认 300")
		}
	}
	if e.HostRequestBudget == 0 {
		e.HostRequestBudget = 300
	}

	if strings.TrimSpace(os.Getenv("ARTEX_HTTP_USER_AGENT")) != "" {
		e.HTTPUserAgent = "pinned"
	} else {
		e.HTTPUserAgent = "random"
	}

	if v := strings.TrimSpace(os.Getenv("ARTEX_DNS_RESOLVER")); v != "" {
		e.DNSResolver = v
		if !strings.Contains(v, ":") {
			e.Warnings = append(e.Warnings, "ARTEX_DNS_RESOLVER 缺少端口（应为 host:port），将被忽略")
		}
	}

	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LANDLOCK_EXEC"))); {
	case envIsFalse(v):
		e.LandlockExec = "off"
	case v == "" || v == "auto":
		e.LandlockExec = "auto(未探测)"
	default:
		e.LandlockExec = v
	}

	e.LLMProxy = redactURL(os.Getenv("ARTEX_LLM_PROXY"))
	for _, h := range strings.Split(os.Getenv("ARTEX_TOOLING_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			e.ToolingHosts = append(e.ToolingHosts, h)
		}
	}

	e.AllowSelfTarget = !envIsFalse(os.Getenv("ARTEX_ALLOW_SELF_TARGET"))
	e.AllowLocalTargets = !envIsFalse(os.Getenv("ARTEX_NOTIFY_ALLOW_LOCAL"))

	e.HardeningRules = "on"
	if envIsFalse(os.Getenv("ARTEX_HARDENING_RULES")) {
		e.HardeningRules = "off"
	}
	e.UAShim = "on"
	if envIsFalse(os.Getenv("ARTEX_UA_SHIM")) {
		e.UAShim = "off"
	}

	if e.Sandbox == "off" {
		e.Warnings = append(e.Warnings, "沙箱关闭时 pyguard/git/pip 拦截仍然生效，但目标代码与本体同 uid")
	}
	return e
}

// LogEffectiveSettings 打印一行（脱敏后的）配置快照。
func LogEffectiveSettings() {
	raw, err := json.Marshal(EffectiveSettings())
	if err != nil {
		log.Printf("[effective] marshal failed: %v", err)
		return
	}
	log.Printf("[effective] %s", raw)
}
