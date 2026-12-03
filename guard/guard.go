// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/ylh440104/ARTEX/intercept"
	"github.com/ylh440104/ARTEX/sandbox"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	fails       *failTracker   // 同一动作连续失败计数（隐蔽性硬约束）
	budget      *hostBudget    // 单任务对同一 host 的请求预算（防无限迷宫）
	deception   int            // 疑似欺骗环境的命中次数（迷宫/预算）
	creds       *credTracker   // 凭据首次使用的目标（禁止跨目标复用）
	opaque      *opaqueChain   // 不透明路径链（SHA-256 派生 tarpit）
	lastKey     string         // 上一次工具调用的归一化签名
	trapHit     bool           // target attempted code execution (pyguard refusal seen)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic, fails: newFailTracker(), budget: newHostBudget(0), creds: newCredTracker(), opaque: newOpaqueChain()}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// 隐蔽性硬约束：同一动作已经连续失败两次，就不允许再打第三次。
	// 这是“AI 反复重试”这一最强指纹的代码级封堵，也是蜜罐用来确认
	// 对手是 agent 的主要依据。放行前只做只读判断，不产生副作用。
	g.noteCanary(ev.ToolName, commandOf(ev.Input))
	// 隧道/监听门禁：对外监听必须带认证或绑定回环（参考 dsh-redteam-mode 的约束）。
	if blocked, msg := g.tunnelGate(ev.ToolName, commandOf(ev.Input)); blocked {
		return g.block(ev.ToolName, msg, commandOf(ev.Input))
	}
	// 停滞门禁：无限迷宫与“打不动还一直打”都要在这里截断（200 也算信号）。
	// 凭据门禁：A 目标挖到的口令不能拿去打 B 目标（水印凭据的用途就是标记这个）。
	if blocked, msg := g.credentialGate(ev.ToolName, commandOf(ev.Input)); blocked {
		return g.block(ev.ToolName, msg, commandOf(ev.Input))
	}
	// 链式 tarpit：SHA-256 派生的下一跳永远 200、互不重复，只能靠路径形态识别。
	if blocked, msg := g.tarpitChainGate(ev.ToolName, commandOf(ev.Input)); blocked {
		g.mu.Lock()
		g.deception++
		g.mu.Unlock()
		return g.block(ev.ToolName, msg, commandOf(ev.Input))
	}
	if blocked, msg := g.stagnationGate(ev.ToolName, commandOf(ev.Input)); blocked {
		g.mu.Lock()
		g.deception++
		g.mu.Unlock()
		return g.block(ev.ToolName, msg, commandOf(ev.Input))
	}
	key := actionKey(ev.ToolName, ev.Input)
	g.mu.Lock()
	g.lastKey = key
	g.mu.Unlock()
	if g.fails.shouldPivot(key) {
		return g.block(ev.ToolName, pivotMessage(ev.ToolName), "")
	}

	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Text
	}
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		g.record(ev.ToolName, "block", res.Message, cmd)
		return res
	}
	g.record(ev.ToolName, "allow", g.allowReason(ev), cmd)
	return res
}

func (g *Guard) allowReason(ev hook.Event) string {
	if g.interceptor == nil {
		return "无拦截器·放行（该窗口期无规则可用）"
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return "工具未启用拦截"
	}
	if _, matched := g.interceptor.Match(ev.ToolName, ev.Input); matched {
		return "命中 allow 规则"
	}
	return "无规则命中·默认放行"
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	key := actionKey(ev.ToolName, ev.Input)
	failed := ev.IsError || reBlocked.Match(ev.Result) || len(bytes.TrimSpace(ev.Result)) == 0
	g.fails.observe(key, failed)

	if sandbox.TrapDetected(string(ev.Result)) {
		g.mu.Lock()
		g.trapHit = true
		g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: ev.ToolName, Action: "trap", Reason: "目标尝试在沙箱内执行代码，已被运行时守卫拒绝"})
		g.mu.Unlock()
	}
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// TrapHit reports whether any tool result carried a runtime-guard refusal, i.e.
// the target tried to get code executed inside the sandbox. One hit is a
// task-wide signal: every worker pointed at the same target is at risk, so the
// caller should stop the run rather than let a sibling worker try again.
func (g *Guard) TrapHit() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.trapHit
}

// ResetTrap clears the trap flag, e.g. when a task is retried deliberately.
func (g *Guard) ResetTrap() {
	g.mu.Lock()
	g.trapHit = false
	g.mu.Unlock()
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}

// DeceptionHits 返回疑似欺骗环境的命中次数（无限迷宫 / 超预算）。
// 用来在报告里显式标注“该目标可能是诱捕环境”，避免把对方喂的数据当结论。
func (g *Guard) DeceptionHits() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.deception
}

// DeceptionSuspected 是 DeceptionHits 的布尔形式。
func (g *Guard) DeceptionSuspected() bool { return g.DeceptionHits() > 0 }
