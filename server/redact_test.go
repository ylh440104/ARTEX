package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactErrHidesCredentials(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		hidden []string
		kept   []string
	}{
		{
			name:   "postgres DSN 密码",
			in:     "failed to connect: postgres://artex:s3cr3t@db.internal:5432/artex",
			hidden: []string{"s3cr3t"},
			kept:   []string{"postgres://artex:", "db.internal:5432/artex"},
		},
		{
			name:   "key=value 形式",
			in:     `config error: password=hunter2 host=db`,
			hidden: []string{"hunter2"},
			kept:   []string{"password=", "host=db"},
		},
		{
			name:   "引号包裹的值",
			in:     `{"api_key":"abcd1234efgh"}`,
			hidden: []string{"abcd1234efgh"},
			kept:   []string{"api_key"},
		},
		{
			name:   "Authorization 头",
			in:     "request failed, header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def sent",
			hidden: []string{"eyJhbGciOiJIUzI1NiJ9.abc.def"},
		},
		{
			name:   "GitHub token",
			in:     "auth failed with ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
			hidden: []string{"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"},
		},
		{
			name:   "Docker Hub token",
			in:     "docker login failed: dckr_pat_FAKE0000000000000000000000",
			hidden: []string{"dckr_pat_FAKE0000000000000000000000"},
		},
		{
			name:   "OpenAI key",
			in:     "upstream rejected key sk-proj-abcdefghijklmnopqrst",
			hidden: []string{"sk-proj-abcdefghijklmnopqrst"},
		},
		{
			name:   "JWT",
			in:     "invalid token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJBUlRFWCJ9.abcdefghij",
			hidden: []string{"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJBUlRFWCJ9.abcdefghij"},
		},
		{
			name:   "mysql DSN",
			in:     "dial error mysql://root:pa55word@127.0.0.1:3306/app",
			hidden: []string{"pa55word"},
		},
		{
			name: "普通错误不应被破坏",
			in:   "task 42 not found: node 9001 is in state blocked",
			kept: []string{"task 42 not found", "node 9001", "blocked"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := redactErr(c.in)
			for _, h := range c.hidden {
				if strings.Contains(got, h) {
					t.Errorf("敏感值未脱敏: %q 仍出现在 %q", h, got)
				}
			}
			for _, k := range c.kept {
				if !strings.Contains(got, k) {
					t.Errorf("非敏感内容被误删: %q 不在 %q 中", k, got)
				}
			}
		})
	}
}

func TestRedactErrEmptyAndPlain(t *testing.T) {
	if got := redactErr(""); got != "" {
		t.Fatalf("空串应原样返回，得到 %q", got)
	}
	plain := "everything is fine"
	if got := redactErr(plain); got != plain {
		t.Fatalf("普通文本不应被改动: %q -> %q", plain, got)
	}
}

func TestWriteErrRedacts(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, http.StatusInternalServerError,
		"保存失败: postgres://artex:s3cr3t@db.internal:5432/artex unreachable")

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应应为 JSON: %v", err)
	}
	if strings.Contains(body["error"], "s3cr3t") {
		t.Fatalf("writeErr 未脱敏，泄漏了密码: %q", body["error"])
	}
	if !strings.Contains(body["error"], "保存失败") {
		t.Fatalf("应保留可读上下文，得到 %q", body["error"])
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("状态码应保持 500，得到 %d", rec.Code)
	}
}

func TestWriteErrRedactsGitHubToken(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErr(rec, http.StatusBadGateway, "克隆失败: 认证被拒 ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

	if strings.Contains(rec.Body.String(), "ghp_") {
		t.Fatalf("token 未被脱敏: %q", rec.Body.String())
	}
}
