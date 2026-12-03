package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsLoopbackOrigin(t *testing.T) {
	yes := []string{
		"http://localhost:5173",
		"http://localhost",
		"https://localhost:3000",
		"http://127.0.0.1:5173",
		"http://127.0.0.1",
		"http://[::1]:5173",
	}
	for _, o := range yes {
		if !isLoopbackOrigin(o) {
			t.Errorf("%q 应判定为回环来源", o)
		}
	}

	no := []string{
		"",
		"https://evil.example.com",
		"http://192.168.1.10:5173",
		"http://10.0.0.5",
		"//localhost",
		"localhost:5173",
		"file:///etc/passwd",
		"http://127.0.0.1.evil.com",
		"http://localhost.evil.com",
		"javascript:alert(1)",
	}
	for _, o := range no {
		if isLoopbackOrigin(o) {
			t.Errorf("%q 不应判定为回环来源", o)
		}
	}
}

func TestCorsAllowsAuthorizationHeader(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	rec := httptest.NewRecorder()

	r := httptest.NewRequest("OPTIONS", "/api/tasks", nil)
	r.Header.Set("Origin", "http://localhost:5173")
	r.Header.Set("Access-Control-Request-Headers", "authorization")
	cors(next).ServeHTTP(rec, r)

	allow := rec.Header().Get("Access-Control-Allow-Headers")
	if allow == "" || !containsToken(allow, "Authorization") {
		t.Fatalf("Allow-Headers 必须包含 Authorization，得到 %q", allow)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Fatalf("回环来源应被回显，得到 %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("回环来源应允许携带凭据，得到 %q", got)
	}
}

func TestCorsDoesNotReflectForeignOriginWithCredentials(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	rec := httptest.NewRecorder()

	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Origin", "https://evil.example.com")
	cors(next).ServeHTTP(rec, r)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got == "https://evil.example.com" {
		t.Fatal("非回环来源不得被回显，否则任意站点可发起带凭据请求")
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got == "true" {
		t.Fatal("非回环来源不得允许携带凭据")
	}
}

func TestCorsPreflightShortCircuits(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(200)
	})
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("OPTIONS", "/api/tasks", nil)
	cors(next).ServeHTTP(rec, r)

	if called {
		t.Fatal("OPTIONS 预检不应穿透到下游 handler")
	}
	if rec.Code != 204 {
		t.Fatalf("预检应返回 204，得到 %d", rec.Code)
	}
}

func containsToken(list, want string) bool {
	for _, part := range strings.Split(list, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}
