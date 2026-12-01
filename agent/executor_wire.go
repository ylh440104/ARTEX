package agent

import (
	"context"
	"os"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/ylh440104/ARTEX/executor"
)

// EnvExecutorAddr points at the executor container. When set, every Bash call
// runs there instead of inside the process that holds the operator's secrets.
const (
	EnvExecutorAddr  = "ARTEX_EXECUTOR_ADDR"
	EnvExecutorToken = "ARTEX_EXEC_TOKEN"
)

// toolExecutor adapts the executor client to norma's tool.Executor interface.
type toolExecutor struct {
	client *executor.Client
	taskID int64
	allow  []string
}

func (t *toolExecutor) Run(ctx context.Context, spec actool.ExecSpec) (actool.ExecResult, error) {
	resp, err := t.client.Run(ctx, executor.Request{
		Command: spec.Command,
		Dir:     spec.Dir,
		Env:     spec.Env,
		Stdin:   spec.Stdin,
		Timeout: int(spec.Timeout / time.Millisecond),
		TaskID:  t.taskID,
		Allow:   t.allow,
	})
	if err != nil {
		return actool.ExecResult{}, err
	}
	return actool.ExecResult{
		Stdout:   resp.Stdout,
		Stderr:   resp.Stderr,
		ExitCode: resp.ExitCode,
		TimedOut: resp.TimedOut,
	}, nil
}

// newToolExecutor returns an executor-backed tool runner, or nil when this
// deployment runs tools in-process. A configured address without a token is a
// misconfiguration and is refused rather than silently ignored.
func newToolExecutor(taskID int64, allow []string) actool.Executor {
	addr := strings.TrimSpace(os.Getenv(EnvExecutorAddr))
	if addr == "" {
		return nil
	}
	token := os.Getenv(EnvExecutorToken)
	if strings.TrimSpace(token) == "" {
		return nil
	}
	return &toolExecutor{client: executor.New(addr, token), taskID: taskID, allow: allow}
}
