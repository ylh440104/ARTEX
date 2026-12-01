// Package executor implements the control-plane side of the tool execution
// split: instead of running target-facing commands inside the process that
// holds the database credentials, the LLM key and the console signing key, the
// agent sends them to a separate container over a narrow, authenticated channel.
//
// Wire format is length-prefixed JSON in both directions. One request per
// connection keeps the protocol trivial to reason about and impossible to
// smuggle extra state through.
package executor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Request is one command for the executor container.
type Request struct {
	Token   string   `json:"token"`
	Command string   `json:"command"`
	Dir     string   `json:"dir,omitempty"`
	Env     []string `json:"env,omitempty"`
	Stdin   string   `json:"stdin,omitempty"`
	Timeout int      `json:"timeout_ms,omitempty"`
	// TaskID lets the executor attribute the call (per-task uid / logging).
	TaskID int64 `json:"task_id,omitempty"`
	// Allow is the task's egress allowlist (addresses / CIDRs). The executor
	// filters its own uid by it; empty means "no scope" and drops everything
	// except loopback and DNS.
	Allow []string `json:"allow,omitempty"`
}

// Response is the executor's answer. Stdout and stderr stay separate so the
// caller can keep the same formatting rules it used locally.
type Response struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
	TimedOut bool   `json:"timed_out"`
	Error    string `json:"error,omitempty"`
}

// ErrUnavailable means no executor is configured; callers should fall back to
// in-process execution (or refuse, depending on their policy).
var ErrUnavailable = errors.New("executor: not configured")

// Client talks to one executor endpoint.
type Client struct {
	Addr  string
	Token string
	// DialTimeout bounds connection establishment only; command timeouts are
	// carried in the request and enforced by the executor.
	DialTimeout time.Duration
}

// New builds a client for addr ("host:port" or a unix socket path).
func New(addr, token string) *Client {
	return &Client{Addr: strings.TrimSpace(addr), Token: token, DialTimeout: 10 * time.Second}
}

// Enabled reports whether the client has somewhere to send commands.
func (c *Client) Enabled() bool { return c != nil && c.Addr != "" }

// Run sends one command and waits for the result.
func (c *Client) Run(ctx context.Context, req Request) (Response, error) {
	if !c.Enabled() {
		return Response{}, ErrUnavailable
	}
	req.Token = c.Token
	if req.Timeout <= 0 {
		req.Timeout = 120000
	}
	// Give the executor a grace window beyond the command timeout so it can
	// report TimedOut instead of us guessing from a closed connection.
	deadline := time.Duration(req.Timeout)*time.Millisecond + 15*time.Second

	dialer := &net.Dialer{Timeout: c.DialTimeout}
	conn, err := dialer.DialContext(ctx, networkFor(c.Addr), c.Addr)
	if err != nil {
		return Response{}, fmt.Errorf("executor: dial %s: %w", c.Addr, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(deadline))
	}

	if err := writeFrame(conn, req); err != nil {
		return Response{}, fmt.Errorf("executor: send: %w", err)
	}
	var resp Response
	if err := readFrame(conn, &resp); err != nil {
		return Response{}, fmt.Errorf("executor: recv: %w", err)
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

func networkFor(addr string) string {
	if strings.HasPrefix(addr, "/") {
		return "unix"
	}
	return "tcp"
}

func writeFrame(w io.Writer, v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func readFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 64<<20 {
		return fmt.Errorf("frame too large: %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}
