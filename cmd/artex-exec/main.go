// Command artex-exec runs inside the executor container: it accepts commands
// from the control plane over an authenticated channel and runs them here, in a
// process that never holds the database credentials, the LLM key or the console
// signing key.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ylh440104/ARTEX/executor"
	"github.com/ylh440104/ARTEX/sandbox"
)

func main() {
	addr := flag.String("addr", ":9100", "listen address (host:port or unix socket path)")
	token := flag.String("token", "", "shared token (or ARTEX_EXEC_TOKEN)")
	root := flag.String("root", "/app/data/tasks", "only allow commands under this directory")
	maxOut := flag.Int("max-output", 1<<20, "per-stream output cap in bytes")
	timeout := flag.Duration("timeout", 120*time.Second, "default command timeout")
	enforceEgress := flag.Bool("enforce-egress", true, "apply the task allowlist to this uid (needs CAP_NET_ADMIN)")
	flag.Parse()

	tok := *token
	if tok == "" {
		tok = os.Getenv("ARTEX_EXEC_TOKEN")
	}
	srv, err := executor.NewServer(executor.Config{
		Addr:           *addr,
		Token:          tok,
		Root:           *root,
		MaxOutputBytes: *maxOut,
		DefaultTimeout: *timeout,
		EnforceEgress:  *enforceEgress,
		// ARTEX_LANDLOCK_EXEC：留空=自动（二进制存在且内核 ABI>=1 才启用），
		// off=关闭，其它值=指定路径。自动模式的两个条件缺一不可。
		LandlockExec: executor.ResolveLandlockExec(
			os.Getenv("ARTEX_LANDLOCK_EXEC"),
			func(p string) bool { _, err := os.Stat(p); return err == nil },
			sandbox.LandlockABI(),
		),
	})
	if err != nil {
		log.Fatalf("[exec] %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Printf("[exec] listening on %s (root=%s)", *addr, *root)
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("[exec] serve: %v", err)
	}
}
