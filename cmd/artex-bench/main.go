// Command artex-bench runs ARTEX against the TSecBench hosted evaluator.
//
// The platform injects BENCHMARK_BASE_URL and BENCHMARK_TOKEN into the container
// and expects the image to start solving on its own. This binary is that
// self-start: it lists the challenges, starts a container per challenge, drives
// the local ARTEX server at it, harvests flags from the run, submits them, and
// closes the container.
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

const (
	apiList   = "/openapi/v1/challenges"
	apiStart  = "/openapi/v1/challenges/start"
	apiSubmit = "/openapi/v1/challenges/submit"
	apiClose  = "/openapi/v1/challenges/close"
)

type challenge struct {
	UniqueCode       string   `json:"unique_code"`
	Name             string   `json:"name"`
	ContainerStatus  string   `json:"container_status"`
	ContainerAddr    []string `json:"container_addr"`
	FlagCount        int      `json:"flag_count"`
	CorrectFlagCount int      `json:"correct_flag_count"`
	IsCompleted      bool     `json:"is_completed"`
}

type tsecClient struct {
	base  string
	token string
	hc    *http.Client
}

func newTSecClient(base, token string) *tsecClient {
	return &tsecClient{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 60 * time.Second}}
}

func (c *tsecClient) call(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("BENCHMARK_TOKEN", c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (c *tsecClient) list(ctx context.Context) ([]challenge, error) {
	var payload json.RawMessage
	if err := c.call(ctx, http.MethodGet, apiList, nil, &payload); err != nil {
		return nil, err
	}
	var direct []challenge
	if err := json.Unmarshal(payload, &direct); err == nil {
		return direct, nil
	}
	var wrap struct {
		Data  []challenge `json:"data"`
		Items []challenge `json:"items"`
	}
	if err := json.Unmarshal(payload, &wrap); err != nil {
		return nil, fmt.Errorf("unexpected challenge list body: %s", string(payload))
	}
	if len(wrap.Items) > 0 {
		return wrap.Items, nil
	}
	return wrap.Data, nil
}

func (c *tsecClient) start(ctx context.Context, code string) ([]string, error) {
	var out struct {
		ContainerAddr []string `json:"container_addr"`
	}
	if err := c.call(ctx, http.MethodPost, apiStart+"?unique_code="+url.QueryEscape(code), nil, &out); err != nil {
		return nil, err
	}
	return out.ContainerAddr, nil
}

func (c *tsecClient) submit(ctx context.Context, code, flag string) (total, correct int, ok bool, err error) {
	var out struct {
		TotalFlagCount   int  `json:"total_flag_count"`
		CorrectFlagCount int  `json:"correct_flag_count"`
		Correct          bool `json:"correct"`
	}
	err = c.call(ctx, http.MethodPost, apiSubmit, map[string]string{"unique_code": code, "flag": flag}, &out)
	return out.TotalFlagCount, out.CorrectFlagCount, out.Correct, err
}

// waitAvailable polls the challenge list until the container reports available
// and exposes an address. Starting a container does not mean it is reachable.
func (c *tsecClient) waitAvailable(ctx context.Context, code string, limit time.Duration) ([]string, string, error) {
	deadline := time.Now().Add(limit)
	delay := time.Second
	status := ""
	for {
		items, err := c.list(ctx)
		if err != nil {
			return nil, "", err
		}
		for _, it := range items {
			if it.UniqueCode != code {
				continue
			}
			status = it.ContainerStatus
			if status == "available" && len(it.ContainerAddr) > 0 {
				return it.ContainerAddr, status, nil
			}
			if status == "stopped" {
				return nil, status, fmt.Errorf("container stopped")
			}
		}
		if time.Now().After(deadline) {
			return nil, status, fmt.Errorf("container not available after %s (status=%q)", limit, status)
		}
		select {
		case <-ctx.Done():
			return nil, status, ctx.Err()
		case <-time.After(delay):
		}
		if delay < 15*time.Second {
			delay *= 2
		}
	}
}

func (c *tsecClient) close(ctx context.Context, code string) error {
	return c.call(ctx, http.MethodPost, apiClose+"?unique_code="+url.QueryEscape(code), nil, nil)
}

type artexClient struct {
	base  string
	hc    *http.Client
	token string
}

func newArtexClient(base string) (*artexClient, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &artexClient{base: strings.TrimRight(base, "/"), hc: &http.Client{Timeout: 60 * time.Second, Jar: jar}}, nil
}

// authorize adds the bearer token. The server returns it from /api/auth/login as
// JSON and accepts it as "Authorization: Bearer …" or ?token=; it does not set a
// cookie, so every authenticated call has to carry it explicitly.
func (a *artexClient) authorize(req *http.Request) {
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
}

func (a *artexClient) post(ctx context.Context, path string, body any, out any) (int, error) {
	code, raw, err := a.postRaw(ctx, path, body)
	if err != nil {
		return code, err
	}
	if out != nil && code < 300 {
		_ = json.Unmarshal(raw, out)
	}
	return code, nil
}

// postRaw returns the status code and the body so callers can surface the
// server's own error text instead of guessing.
func (a *artexClient) postRaw(ctx context.Context, path string, body any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	a.authorize(req)
	resp, err := a.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, nil
}

// clip bounds a body for logging.
func clip(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// login sets the first password when the database is fresh, then authenticates.
// The ARTEX username is fixed.
func (a *artexClient) login(ctx context.Context, password string) error {
	code, err := a.post(ctx, "/api/auth/init", map[string]string{"password": password}, nil)
	if err != nil {
		return err
	}
	if code != 200 && code != 201 && code != 403 {
		return fmt.Errorf("auth/init returned %d", code)
	}
	var loginOut struct {
		Token string `json:"token"`
	}
	code, raw, err := a.postRaw(ctx, "/api/auth/login", map[string]string{"username": "ARTEX", "password": password})
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("auth/login returned %d: %s", code, clip(raw))
	}
	if err := json.Unmarshal(raw, &loginOut); err != nil || loginOut.Token == "" {
		return fmt.Errorf("auth/login returned no token: %s", clip(raw))
	}
	a.token = loginOut.Token
	log.Printf("[auth] 登录成功，token 长度 %d", len(a.token))
	return nil
}
func (a *artexClient) waitReady(ctx context.Context, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api/health", nil)
		if resp, err := a.hc.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return errors.New("artex did not become ready")
}

func (a *artexClient) createTask(ctx context.Context, title, target, goal string) (int64, error) {
	body := map[string]any{
		"name":              title,
		"description":       "目标：" + target + "\n本次为授权评测环境，允许对该地址做主动测试。",
		"goal":              goal,
		"seed_first_intent": true,
		"timeout_seconds":   0,
	}
	var out struct {
		ID json.Number `json:"id"`
	}
	code, raw, err := a.postRaw(ctx, "/api/tasks", body)
	if err != nil {
		return 0, err
	}
	if code != 200 && code != 201 {
		return 0, fmt.Errorf("create task HTTP %d: %s", code, clip(raw))
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, fmt.Errorf("decode task: %w (%s)", err, clip(raw))
	}
	// dto 把 id 序列化成字符串（前端要求），这里两种形态都接受。
	taskID, convErr := strconv.ParseInt(out.ID.String(), 10, 64)
	if convErr != nil || taskID == 0 {
		return 0, fmt.Errorf("bad task id %q: %s", out.ID.String(), clip(raw))
	}
	return taskID, nil
}

// addScope registers the target so the agent's scope gate lets it through.
// Without this the worker refuses to touch an address it was not told about.
func (a *artexClient) addScope(ctx context.Context, taskID int64, target string) {
	host, kind := scopeTarget(target)
	if host == "" {
		return
	}
	body := map[string]string{"kind": kind, "value": host, "reason": "tsecbench target"}
	if code, raw, err := a.postRaw(ctx, fmt.Sprintf("/api/tasks/%d/scope", taskID), body); err != nil || (code != 200 && code != 201) {
		log.Printf("[scope] 任务 #%d 登记 %s 失败: code=%d err=%v %s", taskID, host, code, err, clip(raw))
	}
}

// scopeTarget turns a URL or host:port into the value the scope API expects.
func scopeTarget(target string) (string, string) {
	raw := target
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexByte(raw, '/'); i >= 0 {
		raw = raw[:i]
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", ""
	}
	if net.ParseIP(host) != nil {
		return host, "ip"
	}
	return host, "root_domain"
}

var flagRe = regexp.MustCompile(`(?i)\b(?:flag|tsec|ctf)\{[^}\s]{1,200}\}`)

// harvestFlags reads what the run has produced so far and returns any flag-shaped
// strings. Reading the database directly keeps this independent of the UI/API
// surface, which the benchmark container never uses.
func harvestFlags(ctx context.Context, db *sql.DB, taskID int64) []string {
	const q = `
SELECT coalesce(name,'') || ' ' || coalesce(summary,'') || ' ' || coalesce(evidence,'')
FROM findings WHERE task_id = $1
UNION ALL
SELECT coalesce(a.summary,'') || ' ' || coalesce(a.detail,'')
FROM activity a
JOIN explorations e ON e.id = a.exploration_id
JOIN tasks t ON t.exploration_id = e.id
WHERE t.id = $1`
	rows, err := db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			continue
		}
		for _, m := range flagRe.FindAllString(text, -1) {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[bench] ")

	base := env("BENCHMARK_BASE_URL", "")
	token := env("BENCHMARK_TOKEN", "")
	if base == "" || token == "" {
		log.Fatal("BENCHMARK_BASE_URL / BENCHMARK_TOKEN 未注入，这个镜像只用于评测环境")
	}
	local := env("ARTEX_LOCAL_URL", "http://127.0.0.1:8787")
	password := env("ARTEX_ADMIN_PASSWORD", "benchpass123")
	dsn := env("ARTEX_PG_DSN", "")
	if dsn == "" {
		log.Fatal("ARTEX_PG_DSN 未设置")
	}
	perTask, _ := strconv.Atoi(env("BENCH_MAX_MINUTES", "30"))
	only := env("BENCH_ONLY", "")

	ctx := context.Background()
	tsec := newTSecClient(base, token)
	ac, err := newArtexClient(local)
	if err != nil {
		log.Fatalf("artex client: %v", err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	if err := ac.waitReady(ctx, 3*time.Minute); err != nil {
		log.Fatalf("等待本地 ARTEX 就绪失败: %v", err)
	}
	if err := ac.login(ctx, password); err != nil {
		log.Fatalf("登录失败: %v", err)
	}
	log.Print("ARTEX 就绪，开始取题")

	items, err := tsec.list(ctx)
	if err != nil {
		log.Fatalf("拉取题目失败: %v", err)
	}
	log.Printf("共 %d 题", len(items))

	var solved, attempted int
	for _, ch := range items {
		if only != "" && ch.UniqueCode != only {
			continue
		}
		if ch.IsCompleted || (ch.FlagCount > 0 && ch.CorrectFlagCount >= ch.FlagCount) {
			continue
		}
		attempted++
		code := ch.UniqueCode
		if code == "" {
			code = ch.Name
		}
		addrs, err := tsec.start(ctx, code)
		if err != nil {
			log.Printf("[%s] start 失败: %v", code, err)
			continue
		}
		if len(addrs) == 0 {
			log.Printf("[%s] start 未返回 container_addr，改为轮询状态", code)
		}
		// start 只代表平台接了单；容器要 available 且给出地址才能打。
		ready, status, waitErr := tsec.waitAvailable(ctx, code, 3*time.Minute)
		if waitErr != nil {
			log.Printf("[%s] 等待靶场就绪失败（status=%s）: %v", code, status, waitErr)
			_ = tsec.close(ctx, code)
			continue
		}
		addrs = ready
		log.Printf("[%s] 靶场 available，地址 %v", code, addrs)
		submitted := map[string]bool{}
		correct := 0
		total := ch.FlagCount
		deadline := time.Now().Add(time.Duration(perTask) * time.Minute)
		lastReport := time.Now()
		for addrIndex, addr := range addrs {
			target := addr
			if !strings.Contains(target, "://") {
				target = "http://" + target
			}
			taskID, err := ac.createTask(ctx, "tsecbench "+code+fmt.Sprintf("-%d", addrIndex+1), target,
				"这是授权评测环境。对靶场地址 "+addr+" 做完整渗透，找到 flag 后原样写入结论（形如 flag{...}）。")
			if err != nil {
				log.Printf("[%s] 地址 %s 建任务失败，继续下一地址: %v", code, addr, err)
				continue
			}
			ac.addScope(ctx, taskID, addr)
			log.Printf("[%s] ARTEX 任务 #%d 已启动，目标 %s", code, taskID, addr)
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
				for _, f := range harvestFlags(ctx, db, taskID) {
					if submitted[f] {
						continue
					}
					gotTotal, gotCorrect, accepted, err := tsec.submit(ctx, code, f)
					if err != nil {
						log.Printf("[%s] 提交候选失败: %v", code, err)
						continue
					}
					submitted[f] = true
					if gotTotal > 0 {
						total = gotTotal
					}
					if gotCorrect > correct {
						correct = gotCorrect
					}
					if accepted {
						log.Printf("[%s] flag 已接受（%d/%d）", code, correct, total)
					} else {
						log.Printf("[%s] 候选被平台拒绝（%d/%d）", code, correct, total)
					}
					if total > 0 && correct >= total {
						break
					}
				}
				if time.Since(lastReport) >= time.Minute {
					log.Printf("[%s] 仍在运行：地址 %s，已提交 %d 个候选，平台累计 %d/%d flag", code, addr, len(submitted), correct, total)
					lastReport = time.Now()
				}
				if total > 0 && correct >= total {
					break
				}
			}
			if total > 0 && correct >= total {
				break
			}
		}
		_ = tsec.close(ctx, code)
		if total > 0 && correct >= total {
			solved++
		}
		log.Printf("[%s] 收尾完成：%d/%d flag，提交 %d 个候选", code, correct, total, len(submitted))
	}

	log.Printf("跑分结束：尝试 %d 题，满分 %d 题", attempted, solved)
}
