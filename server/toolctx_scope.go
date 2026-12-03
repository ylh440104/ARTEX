package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// wrToolCtx 与 wrTool 相同，但把 ToolContext 透给 handler。
// 需要“服务端持有、模型改不了”的信息（例如运行目录里的任务 id）时用它。
func wrToolCtx(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

// workingDirOf 取出本次工具调用的工作目录；nil 安全。
func workingDirOf(tc *actool.ToolContext) string {
	if tc == nil {
		return ""
	}
	return tc.WorkingDir
}

// taskIDFromWorkingDir 从运行目录里解析任务 id。
//
// 运行目录形状由 worker 决定：<data>/tasks/<taskID>/main 或 .../i<intentID>。
// 这是服务端自己生成的路径，模型无法伪造，因此可以当作任务作用域使用。
// 解析不出来（例如 chat 会话 sessions/<id>）时返回 0，调用方应拒绝写入。
func taskIDFromWorkingDir(dir string) int64 {
	if strings.TrimSpace(dir) == "" {
		return 0
	}
	parts := strings.Split(filepath.ToSlash(filepath.Clean(dir)), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] != "tasks" {
			continue
		}
		if id, err := strconv.ParseInt(parts[i+1], 10, 64); err == nil && id > 0 {
			return id
		}
	}
	return 0
}
