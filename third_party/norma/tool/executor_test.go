package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type fakeExecutor struct {
	called bool
	spec   ExecSpec
	res    ExecResult
	err    error
}

func (f *fakeExecutor) Run(_ context.Context, spec ExecSpec) (ExecResult, error) {
	f.called = true
	f.spec = spec
	return f.res, f.err
}

// When an executor is configured the Bash tool must not spawn anything locally:
// the whole point is that the command runs where the secrets are not.
func TestBashRoutesToExecutor(t *testing.T) {
	fake := &fakeExecutor{res: ExecResult{Stdout: "remote-output\n"}}
	tc := &ToolContext{WorkingDir: "/app/data/tasks/7", Executor: fake, Env: []string{"HTTP_PROXY=http://127.0.0.1:8899"}}

	raw := json.RawMessage(`{"command":"id","timeout_ms":5000}`)
	res, err := NewBash().Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !fake.called {
		t.Fatal("executor was not used")
	}
	if fake.spec.Command != "id" || fake.spec.Dir != "/app/data/tasks/7" {
		t.Fatalf("spec not forwarded: %+v", fake.spec)
	}
	if fake.spec.Timeout != 5*time.Second {
		t.Fatalf("timeout not forwarded: %v", fake.spec.Timeout)
	}
	if len(fake.spec.Env) != 1 || !strings.Contains(fake.spec.Env[0], "HTTP_PROXY") {
		t.Fatalf("session env not forwarded: %v", fake.spec.Env)
	}
	if !strings.Contains(resultText(res), "remote-output") {
		t.Fatalf("unexpected result: %s", resultText(res))
	}
}

func TestBashExecutorFormatsExitCodeAndTimeout(t *testing.T) {
	raw := json.RawMessage(`{"command":"false"}`)

	exit := &fakeExecutor{res: ExecResult{Stdout: "boom", ExitCode: 2}}
	if got := resultText(mustCall(t, raw, &ToolContext{Executor: exit})); !strings.Contains(got, "[exit code 2]") {
		t.Fatalf("exit code not surfaced: %s", got)
	}

	slow := &fakeExecutor{res: ExecResult{Stdout: "partial", TimedOut: true}}
	if got := resultText(mustCall(t, raw, &ToolContext{Executor: slow})); !strings.Contains(got, "command timed out") {
		t.Fatalf("timeout not surfaced: %s", got)
	}
}

func mustCall(t *testing.T, raw json.RawMessage, tc *ToolContext) Result {
	t.Helper()
	res, err := NewBash().Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	return res
}

func resultText(res Result) string {
	if len(res.Content) == 0 {
		return ""
	}
	return res.Content[0].Text
}
