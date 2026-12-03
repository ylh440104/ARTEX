package tool

import (
	"math/rand"
	"os"
	"strings"
)

// 审计报告（Raven-Gt/ai-agent-attack-signatures）把 norma/0.4 列为 ARTEX 的
// 可归属 UA：只要 web_fetch 直接到达目标，目标侧就能读出这个版本号。
// 默认改成常见浏览器串，并允许用 ARTEX_HTTP_USER_AGENT 显式覆盖。
const defaultHTTPUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

var browserUserAgents = []string{
	defaultHTTPUserAgent,
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) Gecko/20100101 Firefox/129.0",
}

func httpUserAgent() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_HTTP_USER_AGENT")); v != "" {
		return v
	}
	return browserUserAgents[rand.Intn(len(browserUserAgents))]
}