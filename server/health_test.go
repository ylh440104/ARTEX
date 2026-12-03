package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthHidesVersionFromAnonymous(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	rec := httptest.NewRecorder()
	s.health(rec, httptest.NewRequest("GET", "/api/health", nil))

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if body["ok"] != true {
		t.Fatalf("匿名请求仍应拿到 ok=true，得到 %v", body["ok"])
	}
	if _, leaked := body["version"]; leaked {
		t.Fatalf("匿名请求不应拿到版本号，得到 %v", body)
	}
	if _, leaked := body["service"]; leaked {
		t.Fatalf("匿名请求不应拿到服务名，得到 %v", body)
	}
}

func TestHealthExposesVersionWhenAuthenticated(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.health(rec, r)

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是合法 JSON: %v", err)
	}
	if body["version"] != BuildVersion {
		t.Fatalf("认证请求应拿到版本号 %q，得到 %v", BuildVersion, body["version"])
	}
	if body["service"] != "artex" {
		t.Fatalf("认证请求应拿到服务名，得到 %v", body["service"])
	}
}

func TestHealthRejectsForgedToken(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	other := &Server{jwtKey: []byte("ffffffffffffffffffffffffffffffff")}
	tok, err := signJWT(other.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	r := httptest.NewRequest("GET", "/api/health", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	s.health(rec, r)

	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if _, leaked := body["version"]; leaked {
		t.Fatalf("错误密钥签发的 token 不应拿到版本号，得到 %v", body)
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := securityHeaders(next)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	want := map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "same-origin",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q，期望 %q", k, got, v)
		}
	}
}

func TestSecurityHeadersPassThroughStatusAndBody(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(418)
		_, _ = w.Write([]byte("teapot"))
	})
	rec := httptest.NewRecorder()
	securityHeaders(next).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))

	if rec.Code != 418 {
		t.Fatalf("状态码被改写：%d", rec.Code)
	}
	if rec.Body.String() != "teapot" {
		t.Fatalf("响应体被改写：%q", rec.Body.String())
	}
}
