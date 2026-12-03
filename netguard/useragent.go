package netguard

import (
	"math/rand"
	"net/http"
	"os"
	"strings"
)

// Go 默认的 User-Agent 是 "Go-http-client/2.0"。蓝队检测器（例如
// root-justice/artex_antidote）把它归入“通用自动化客户端”，与 curl/、
// python-requests 同档计分（10 分）；再叠加突发请求（30 分）就可以越过
// 60 的判定阈值，触发 429 / tarpit。
//
// 这里提供统一的填充函数：调用方显式设置的 UA 永远优先，只补空缺。
const (
	uaChromeWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	uaSafariMac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
	uaChromeLnx = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	uaFirefox   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:129.0) Gecko/20100101 Firefox/129.0"
)

var browserUAs = []string{uaChromeWin, uaSafariMac, uaChromeLnx, uaFirefox}

// DefaultUserAgent returns the UA to use when a request carries none.
// ARTEX_HTTP_USER_AGENT pins it when a deployment needs a specific value.
func DefaultUserAgent() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_HTTP_USER_AGENT")); v != "" {
		return v
	}
	return browserUAs[rand.Intn(len(browserUAs))]
}

// ApplyDefaultUserAgent fills req's User-Agent only when it is empty, so
// explicit caller headers (web_fetch, enrich, operator code) are never
// overwritten. Returns req for convenient chaining.
func ApplyDefaultUserAgent(req *http.Request) *http.Request {
	if req == nil || req.Header.Get("User-Agent") != "" {
		return req
	}
	req.Header.Set("User-Agent", DefaultUserAgent())
	return req
}
