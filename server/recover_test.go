package server

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoverPanicsReturns500(t *testing.T) {
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/tasks", nil)

	recoverPanics(next).ServeHTTP(rec, r)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic 应转为 500，得到 %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应应为 JSON: %v (body=%q)", err, rec.Body.String())
	}
	if _, ok := body["error"]; !ok {
		t.Fatalf("应返回 error 字段，得到 %v", body)
	}
}

func TestRecoverPanicsDoesNotLeakInternals(t *testing.T) {
	secret := "postgres://user:hunter2@10.1.2.3:5432/db"
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(secret)
	})
	rec := httptest.NewRecorder()
	recoverPanics(next).ServeHTTP(rec, httptest.NewRequest("GET", "/api/tasks", nil))

	if strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("panic 内容不得回显给客户端，得到 %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatal("凭据不得泄漏到响应体")
	}
}

func TestRecoverPanicsPassesThroughNormalResponse(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	rec := httptest.NewRecorder()
	recoverPanics(next).ServeHTTP(rec, httptest.NewRequest("POST", "/api/tasks", nil))

	if rec.Code != 201 {
		t.Fatalf("正常状态码应透传，得到 %d", rec.Code)
	}
	if rec.Body.String() != `{"ok":true}` {
		t.Fatalf("正常响应体应透传，得到 %q", rec.Body.String())
	}
}

func TestRecoverPanicsKeepsEarlyHeaders(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Custom", "yes")
		w.WriteHeader(200)
		panic("after headers")
	})
	rec := httptest.NewRecorder()
	recoverPanics(next).ServeHTTP(rec, httptest.NewRequest("GET", "/api/x", nil))

	if got := rec.Header().Get("X-Custom"); got != "yes" {
		t.Fatalf("已发送的响应头应保留，得到 %q", got)
	}
	if rec.Code != 200 {
		t.Fatalf("已 WriteHeader 后不应再改状态码，得到 %d", rec.Code)
	}
}

func TestStatusRecorderPreservesFlusher(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("SSE 依赖 Flusher，包装后必须保留")
		}
		f.Flush()
	})
	rec := httptest.NewRecorder()
	recoverPanics(next).ServeHTTP(rec, httptest.NewRequest("GET", "/api/logs/stream", nil))
	if !rec.Flushed {
		t.Fatal("Flush 应透传到下层")
	}
}

func TestStatusRecorderPreservesHijacker(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Hijacker); !ok {
			t.Fatal("Hijacker 应在包装后保留")
		}
	})
	rec := &hijackRecorder{ResponseWriter: httptest.NewRecorder()}
	recoverPanics(next).ServeHTTP(rec, httptest.NewRequest("GET", "/api/x", nil))
}

func TestStatusRecorderUnwrap(t *testing.T) {
	inner := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: inner}
	if rec.Unwrap() != http.ResponseWriter(inner) {
		t.Fatal("Unwrap 应返回被包装的 ResponseWriter")
	}
}

type hijackRecorder struct {
	http.ResponseWriter
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, nil
}
