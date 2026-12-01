package tool

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ExecSpec is one command handed to an external executor.
type ExecSpec struct {
	Command string
	Dir     string
	Env     []string
	Stdin   string
	Timeout time.Duration
}

// ExecResult mirrors what a local run would produce.
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
	TimedOut bool
}

// Executor runs commands somewhere else — typically a separate container that
// does not hold the operator's secrets. When ToolContext.Executor is set, the
// Bash tool routes through it instead of spawning a local process, which is what
// keeps "a target talked the agent into running something" from landing in the
// same process space as the database credentials and the console signing key.
type Executor interface {
	Run(ctx context.Context, spec ExecSpec) (ExecResult, error)
}

// runBashRemote is the executor-backed counterpart of runBashSync. Output
// formatting stays identical so prompts and tests do not have to care which
// path ran.
func runBashRemote(ctx context.Context, tc *ToolContext, command string, timeout time.Duration) (Result, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout+30*time.Second)
	defer cancel()

	res, err := tc.Executor.Run(cctx, ExecSpec{
		Command: command,
		Dir:     tc.WorkingDir,
		Env:     tc.Env,
		Timeout: timeout,
	})
	if err != nil {
		return Errorf("Error: executor: " + err.Error()), nil
	}
	out := Capture(tc, res.Stdout+res.Stderr)
	switch {
	case res.TimedOut:
		return Errorf(out + fmt.Sprintf("\n\n[command timed out after %s]", timeout)), nil
	case res.ExitCode != 0:
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, res.ExitCode)), nil
	default:
		if strings.TrimSpace(out) == "" {
			out = "(command produced no output)"
		}
		return Text(out), nil
	}
}
