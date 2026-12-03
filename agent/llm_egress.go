package agent

import (
	"log"
	"os"
	"strings"
	"sync"
)

// 审计里的第四类指纹是时序：AI agent 的首个外连往往是到自己的推理端点
// （长 TLS 会话），然后才开始打目标。目标侧看到“先连某个 SaaS 再打过来”，
// 基本就能判定对手是 agent，而不是人在用工具。
//
// 把模型流量和攻击流量分到不同出口，是消除这条时序特征的唯一办法：
// LLM 走独立代理，工具流量走直连/靶场网络。
//
// 策略：ARTEX_LLM_PROXY 一旦设置，就覆盖 profile 里保存的 proxy。
// 环境变量优先于数据库，是因为隐蔽性属于部署级决策，不该被某个 profile
// 的历史配置悄悄改掉。

var llmProxyWarnOnce sync.Once

func effectiveLLMProxy(profileProxy string) string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")); v != "" {
		return v
	}
	if strings.TrimSpace(profileProxy) == "" {
		llmProxyWarnOnce.Do(func() {
			// 只提示一次，避免刷日志；这是可观测性提醒，不是阻断。
			log.Printf("[stealth] ARTEX_LLM_PROXY 未设置：模型流量与攻击流量共用出口，" +
				"目标侧可观察到“先连推理端点再打过来”的时序")
		})
	}
	return profileProxy
}
