package executor

import "strings"

// DefaultSandboxExecPath 是镜像里 artex-sandbox-exec 的默认位置。
const DefaultSandboxExecPath = "/usr/local/bin/artex-sandbox-exec"

// ResolveLandlockExec 决定是否用 Landlock 辅助程序执行命令。
//
// 语义（按优先级）：
//   - "off" / "0" / "false"：显式关闭，返回空
//   - 其它非空值：当作路径使用（运维指定）
//   - 空值：自动模式——只有辅助程序存在**且**内核 ABI>=1 时才启用
//
// 自动模式必须同时看两个条件：只有二进制但内核不支持，会让每条命令都失败；
// 只有内核支持但没二进制，启用等于没启用。
func ResolveLandlockExec(env string, exists func(string) bool, abi int) string {
	v := strings.TrimSpace(env)
	switch strings.ToLower(v) {
	case "off", "0", "false", "no":
		return ""
	case "", "auto":
		if exists == nil || !exists(DefaultSandboxExecPath) {
			return ""
		}
		if abi <= 0 {
			return ""
		}
		return DefaultSandboxExecPath
	default:
		// 显式路径：不做 ABI 检查——内核不支持时由辅助程序自己报错，
		// 这是运维的明确选择，不该被静默忽略。
		return v
	}
}
