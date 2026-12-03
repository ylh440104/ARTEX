package guard

import "encoding/json"

// 门禁管道（gate pipeline）。
//
// 这半年加的东西越来越多：伪装识别、隧道认证、跨目标凭据、链式 tarpit、
// 停滞预算、动作转向……原先它们是一串写死在 preToolUse 里的 if，
// 顺序靠代码位置，计数靠内联，注释已经和代码错位。
//
// 现在统一成一张显式表：顺序 = 优先级，名字进审计，deception 标记决定
// 命中是否计入“疑似欺骗环境”。新增一道门禁只需在这里加一行。

type gateCtx struct {
	g     *Guard
	tool  string
	cmd   string          // 已解析好的 shell 命令（其它工具为空）
	input json.RawMessage // 原始工具入参：pivot 的动作签名必须与 postToolUse 一致
}

type gate struct {
	name string
	// deception 为真时，命中会计入 Guard.deception，报告据此标注“疑似欺骗环境”。
	deception bool
	run       func(gateCtx) (block bool, msg string)
}

// gates 是全部前置门禁，顺序即优先级（越靠前越先判定）。
//
// 顺序上的取舍：
//   - 伪装/路径类（canary、tunnel、credential、tarpit、stagnation）先于
//     动作转向（pivot）：前者是“这一步本身不该做”，后者是“这一步已经做过两次”。
//   - pivot 放最后：它只在前面都放行时才有意义，否则会用“重复”掩盖真正原因。
var gates = []gate{
	{
		name: "canary",
		// 只登记不拦截：金丝雀路径本身是合法检查项，拦了会误伤正常渗透。
		run: func(c gateCtx) (bool, string) {
			c.g.noteCanary(c.tool, c.cmd)
			return false, ""
		},
	},
	{
		name: "tunnel-auth",
		run: func(c gateCtx) (bool, string) {
			return c.g.tunnelGate(c.tool, c.cmd)
		},
	},
	{
		name: "credential-reuse",
		run: func(c gateCtx) (bool, string) {
			return c.g.credentialGate(c.tool, c.cmd)
		},
	},
	{
		name:      "tarpit-chain",
		deception: true,
		run: func(c gateCtx) (bool, string) {
			return c.g.tarpitChainGate(c.tool, c.cmd)
		},
	},
	{
		name:      "stagnation",
		deception: true,
		run: func(c gateCtx) (bool, string) {
			return c.g.stagnationGate(c.tool, c.cmd)
		},
	},
	{
		name: "action-pivot",
		run: func(c gateCtx) (bool, string) {
			// 必须用原始 input 计算签名：postToolUse 也是这么算的，
			// 换成解析后的命令串会导致两边的 key 永远不相等。
			key := actionKey(c.tool, c.input)
			if c.g.fails.shouldPivot(key) {
				return true, pivotMessage(c.tool)
			}
			return false, ""
		},
	},
}

// runGates 依次执行门禁；返回第一道拦下的门禁名与原因。
func (g *Guard) runGates(tool string, input json.RawMessage, cmd string) (blocked bool, gateName, msg string) {
	c := gateCtx{g: g, tool: tool, cmd: cmd, input: input}
	for _, gt := range gates {
		block, m := gt.run(c)
		if !block {
			continue
		}
		if gt.deception {
			g.mu.Lock()
			g.deception++
			g.mu.Unlock()
		}
		return true, gt.name, m
	}
	return false, "", ""
}

// GateNames 返回门禁顺序，供文档与审计使用。
func GateNames() []string {
	out := make([]string, 0, len(gates))
	for _, gt := range gates {
		out = append(out, gt.name)
	}
	return out
}
