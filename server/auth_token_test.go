package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtractTokenPrefersHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.Header.Set("Authorization", "Bearer abc")
	if got := extractToken(r); got != "abc" {
		t.Fatalf("期望 abc，得到 %q", got)
	}
}

func TestExtractTokenFromCookie(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/tasks", nil)
	r.AddCookie(&http.Cookie{Name: "artex_token", Value: "ck"})
	if got := extractToken(r); got != "ck" {
		t.Fatalf("期望 ck，得到 %q", got)
	}
}

func TestExtractTokenRejectsQueryOnNormalRoutes(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/tasks?token=leak", nil)
	if got := extractToken(r); got != "" {
		t.Fatalf("普通路由不应接受 ?token=，得到 %q", got)
	}
}

func TestExtractTokenAllowsQueryOnSSERoutes(t *testing.T) {
	for _, p := range []string{
		"/api/logs/stream",
		"/api/update/stream",
		"/api/exploration/activity/stream",
		"/api/side-questions/7/events",
	} {
		r := httptest.NewRequest("GET", p+"?token=sse", nil)
		if got := extractToken(r); got != "sse" {
			t.Errorf("%s 应接受 ?token=，得到 %q", p, got)
		}
	}
}

func TestIsSSEPathRejectsLookalikes(t *testing.T) {
	for _, p := range []string{
		"/api/tasks",
		"/api/logs",
		"/api/side-questions/7/events/extra",
		"/apix/side-questions/7/events",
		"/api/side-questions/7/event",
	} {
		if isSSEPath(p) {
			t.Errorf("%s 不应被当作 SSE 路径", p)
		}
	}
}

func TestRequireAuthAcceptsOnlySSEQuery(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}

	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	h := s.requireAuth(next)

	cases := []struct {
		path string
		want int
	}{
		{"/api/tasks?token=" + tok, 401},
		{"/api/logs/stream?token=" + tok, 200},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", c.path, nil))
		if rec.Code != c.want {
			t.Errorf("%s: 期望 %d，得到 %d", c.path, c.want, rec.Code)
		}
	}
}
