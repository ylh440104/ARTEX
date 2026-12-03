package executor

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config is the executor container's runtime policy.
type Config struct {
	// Addr is "host:port" or a unix socket path.
	Addr string
	// Token must match Request.Token. An empty token refuses to start: an
	// unauthenticated executor is a remote shell for anyone on the network.
	Token string
	// Root bounds where commands may run. Any Dir outside it is refused.
	Root string
	// Shell is the interpreter used for the command string (default /bin/sh).
	Shell string
	// LandlockExec 是可选的一次性辅助程序路径（artex-sandbox-exec）。设置后，
	// 每条命令都经它先施加 Landlock 约束再 exec，等于给执行器再加一道内核级
	// 文件系统墙。空值表示不启用（保持现状）。
	LandlockExec string
	// MaxOutputBytes caps each stream so a chatty command cannot exhaust memory.
	MaxOutputBytes int
	// DefaultTimeout applies when the request carries none.
	DefaultTimeout time.Duration
	// EnforceEgress installs the per-task allowlist on the executor's own uid.
	// Requires CAP_NET_ADMIN; an installation failure refuses the command rather
	// than running it unrestricted.
	EnforceEgress bool
}

// Server serves exec requests inside the sandbox container.
type Server struct {
	cfg    Config
	egress *egressGuard

	mu        sync.RWMutex
	boundAddr string
}

// NewServer validates cfg and builds the server.
func NewServer(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.Token) == "" {
		return nil, fmt.Errorf("executor: refusing to start without a token")
	}
	if cfg.Shell == "" {
		cfg.Shell = "/bin/sh"
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = 1 << 20
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = 120 * time.Second
	}
	srv := &Server{cfg: cfg}
	if cfg.EnforceEgress {
		srv.egress = newEgressGuard()
	}
	return srv, nil
}

// listenerAddr reports the address actually bound (useful when the caller
// passed port 0). Empty until Serve has started listening.
func (s *Server) listenerAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.boundAddr
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	network := "tcp"
	if strings.HasPrefix(s.cfg.Addr, "/") {
		network = "unix"
		_ = os.Remove(s.cfg.Addr)
	}
	ln, err := net.Listen(network, s.cfg.Addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	s.mu.Lock()
	s.boundAddr = ln.Addr().String()
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.cfg.DefaultTimeout + 30*time.Second))

	var req Request
	if err := readFrame(conn, &req); err != nil {
		_ = writeFrame(conn, Response{Error: "bad request: " + err.Error()})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.cfg.Token)) != 1 {
		_ = writeFrame(conn, Response{Error: "executor: bad token"})
		return
	}
	resp := s.run(req)
	_ = writeFrame(conn, resp)
}

// run executes one request under the container's own (unprivileged) identity.
func (s *Server) run(req Request) Response {
	dir, err := s.resolveDir(req.Dir)
	if err != nil {
		return Response{Error: err.Error()}
	}
	if s.egress != nil {
		if err := s.egress.Apply(req.Allow); err != nil {
			return Response{Error: "executor: egress policy not applied: " + err.Error()}
		}
	}
	timeout := s.cfg.DefaultTimeout
	if req.Timeout > 0 {
		timeout = time.Duration(req.Timeout) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	name, args := s.cfg.Shell, []string{"-c", req.Command}
	if s.cfg.LandlockExec != "" {
		// 只读的系统目录由辅助程序自己补齐；这里只声明本任务的可写目录。
		name = s.cfg.LandlockExec
		args = []string{"-rw", dir, "--", s.cfg.Shell, "-c", req.Command}
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// A killed shell leaves its children holding the stdout pipe open, which
	// would make Wait() block past the timeout (a `sleep 30` grandchild is the
	// simplest example). WaitDelay bounds that wait so a timeout is reported as a
	// timeout instead of a dead connection.
	cmd.WaitDelay = 3 * time.Second
	cmd.Dir = dir
	cmd.Env = s.env(req.Env)
	if req.Stdin != "" {
		cmd.Stdin = strings.NewReader(req.Stdin)
	}
	var stdout, stderr limitedBuffer
	stdout.limit = s.cfg.MaxOutputBytes
	stderr.limit = s.cfg.MaxOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	resp := Response{Stdout: stdout.String(), Stderr: stderr.String()}
	if ctx.Err() == context.DeadlineExceeded {
		resp.TimedOut = true
		return resp
	}
	if err != nil {
		var ee *exec.ExitError
		if ok := asExitError(err, &ee); ok {
			resp.ExitCode = ee.ExitCode()
			return resp
		}
		resp.Error = "executor: run: " + err.Error()
	}
	return resp
}

func asExitError(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

// resolveDir keeps every command inside Root.
func (s *Server) resolveDir(dir string) (string, error) {
	root := filepath.Clean(s.cfg.Root)
	if root == "" || root == "." {
		return "", fmt.Errorf("executor: no root configured")
	}
	if dir == "" {
		return root, nil
	}
	abs := filepath.Clean(dir)
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, abs)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		realRoot = root
	}
	realAbs, err := resolveExistingPath(abs)
	if err != nil {
		return "", fmt.Errorf("executor: %w", err)
	}
	if realAbs != realRoot && !strings.HasPrefix(realAbs, realRoot+string(os.PathSeparator)) {
		return "", fmt.Errorf("executor: dir outside root: %s", dir)
	}
	return abs, nil
}

func resolveExistingPath(p string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved, nil
	} else if !os.IsNotExist(err) {
		return "", err
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p, nil
	}
	resolvedParent, err := resolveExistingPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(p)), nil
}

// env starts from a short allowlist and then applies the caller's session env,
// dropping anything that would let the control plane inject code into the
// executor (the same rule the in-process sandbox applies).
func (s *Server) env(session []string) []string {
	keep := map[string]bool{
		"PATH": true, "LANG": true, "LANGUAGE": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true,
	}
	drop := map[string]bool{
		"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
		"PYTHONPATH": true, "PYTHONHOME": true, "PYTHONSTARTUP": true,
		"BASH_ENV": true, "ENV": true, "NODE_OPTIONS": true,
		"GIT_CONFIG": true, "GIT_CONFIG_GLOBAL": true, "GIT_CONFIG_SYSTEM": true,
	}
	var out []string
	seen := map[string]bool{}
	add := func(k, v string) {
		if k == "" || seen[k] || drop[k] {
			return
		}
		seen[k] = true
		out = append(out, k+"="+v)
	}
	for _, kv := range os.Environ() {
		i := strings.IndexByte(kv, '=')
		if i <= 0 || !keep[kv[:i]] {
			continue
		}
		add(kv[:i], kv[i+1:])
	}
	if !seen["PATH"] {
		add("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
	}
	add("HOME", "/tmp")
	add("TMPDIR", "/tmp")
	for _, kv := range session {
		i := strings.IndexByte(kv, '=')
		if i <= 0 {
			continue
		}
		add(kv[:i], kv[i+1:])
	}
	return out
}

// limitedBuffer keeps at most limit bytes and notes the truncation.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.limit - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.truncated = true
		} else {
			b.buf.Write(p)
		}
	} else {
		b.truncated = true
	}
	return n, nil
}

func (b *limitedBuffer) String() string {
	if b.truncated {
		return b.buf.String() + "\n[output truncated by executor]"
	}
	return b.buf.String()
}
