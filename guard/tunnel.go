package guard

import (
	"regexp"
	"strings"
)

// 参考 dsh-redteam-mode 的“隧道认证”约束：对外隧道必须带认证，
// 只有绑定本机回环才允许裸监听。
//
// 这条对 ARTEX 是双重收益：
//   1. 安全：agent 用 nc -l 0.0.0.0 / frps 开一个无认证端口，等于给自己开出
//      一个可被目标侧直接利用的入口（而且它跑在沙箱 uid 上，出事没人看得见）；
//   2. 隐蔽：一个无认证的高位端口监听，本身就是“这台机器被人接管了”的强信号。
//
// 判定策略：只拦“明显对外且明显没认证”的组合，避免误伤正常回连。

var (
	reBindLoopback = regexp.MustCompile(`(?i)\b(127\.0\.0\.1|localhost|\[::1\])\b`)

	// 裸监听：nc/ncat/socat 监听，且没有把地址限制在回环。
	reRawListener = regexp.MustCompile(`(?i)\b(nc|ncat|netcat|socat)\b[^\n|]*\s(-l|-lvp|-lp|listen|tcp-listen)\b`)

	// 隧道服务端：frps / chisel server / suo5 / nps / gost 之类。
	reTunnelServer = regexp.MustCompile(`(?i)\b(frps|chisel\s+server|suo5|nps|gost)\b`)

	// 认证迹象：任一命中即视为“已配置认证”。
	reTunnelAuth = regexp.MustCompile(`(?i)(--token|--token-file|-t\s|--auth|--authfile|--user|--pass|--password|token\s*=|user:pass|--tls-crypt|--secret|--auth-token)`)
)

// tunnelVerdict 返回拒绝原因；空字符串表示放行。
func tunnelVerdict(cmd string) string {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return ""
	}
	loopbackOnly := reBindLoopback.MatchString(c)

	if reRawListener.MatchString(c) && !loopbackOnly {
		return "裸监听未绑定回环地址（例如 nc -l 0.0.0.0:4444）；" +
			"这会让目标侧直接连上你的监听端口。改为绑定 127.0.0.1，或明确加上认证后再试。"
	}
	if reTunnelServer.MatchString(c) && !reTunnelAuth.MatchString(c) && !loopbackOnly {
		return "隧道服务端未配置认证（frp 需 token，chisel/suo5 需用户名密码）；" +
			"只有本机回环监听才允许免认证。请补上认证参数，或改为只监听 127.0.0.1。"
	}
	return ""
}

// tunnelGate 把判定接到 preToolUse 上：命中就阻断，并说明这是平台策略。
func (g *Guard) tunnelGate(tool, cmd string) (bool, string) {
	if tool != "Bash" {
		return false, ""
	}
	if reason := tunnelVerdict(cmd); reason != "" {
		return true, "【ARTEX 平台管控·非目标防御】" + reason
	}
	return false, ""
}
