package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func reqFrom(addr string) *http.Request {
	r := httptest.NewRequest("POST", "/api/auth/login", nil)
	r.RemoteAddr = addr
	return r
}

func TestLoginLimiterLocksAfterThreshold(t *testing.T) {
	l := newLoginLimiter()
	key := l.key(reqFrom("10.0.0.1:5000"))

	for i := 0; i < loginMaxFailures-1; i++ {
		l.fail(key)
		if d := l.retryAfter(key); d != 0 {
			t.Fatalf("第 %d 次失败后不应锁定，却得到 %v", i+1, d)
		}
	}
	l.fail(key)
	if d := l.retryAfter(key); d <= 0 {
		t.Fatalf("达到阈值后应锁定，retryAfter=%v", d)
	}
}

func TestLoginLimiterBackoffGrows(t *testing.T) {
	l := newLoginLimiter()
	key := "10.0.0.2"

	for i := 0; i < loginMaxFailures; i++ {
		l.fail(key)
	}
	first := l.retryAfter(key)

	l.fail(key)
	second := l.retryAfter(key)

	if second <= first {
		t.Fatalf("退避应递增：first=%v second=%v", first, second)
	}
	if second > loginMaxLockout {
		t.Fatalf("退避不应超过上限 %v，得到 %v", loginMaxLockout, second)
	}
}

func TestLoginLimiterLockoutCapped(t *testing.T) {
	l := newLoginLimiter()
	key := "10.0.0.3"

	for i := 0; i < loginMaxFailures+20; i++ {
		l.fail(key)
	}
	if d := l.retryAfter(key); d > loginMaxLockout {
		t.Fatalf("退避未封顶：%v > %v", d, loginMaxLockout)
	}
}

func TestLoginLimiterSucceedClears(t *testing.T) {
	l := newLoginLimiter()
	key := "10.0.0.4"

	for i := 0; i < loginMaxFailures; i++ {
		l.fail(key)
	}
	if d := l.retryAfter(key); d <= 0 {
		t.Fatal("应处于锁定状态")
	}

	l.succeed(key)
	if d := l.retryAfter(key); d != 0 {
		t.Fatalf("成功登录后应解除锁定，retryAfter=%v", d)
	}
}

func TestLoginLimiterIsolatesSources(t *testing.T) {
	l := newLoginLimiter()

	for i := 0; i < loginMaxFailures; i++ {
		l.fail("10.0.0.5")
	}
	if d := l.retryAfter("10.0.0.5"); d <= 0 {
		t.Fatal("10.0.0.5 应被锁定")
	}
	if d := l.retryAfter("10.0.0.6"); d != 0 {
		t.Fatalf("其他来源不应受影响，retryAfter=%v", d)
	}
}

func TestLoginLimiterKeyIgnoresPort(t *testing.T) {
	l := newLoginLimiter()
	if a, b := l.key(reqFrom("10.0.0.7:1111")), l.key(reqFrom("10.0.0.7:2222")); a != b {
		t.Fatalf("同源不同端口应归一：%q vs %q", a, b)
	}
}

func TestLoginLimiterWindowExpiry(t *testing.T) {
	l := newLoginLimiter()
	key := "10.0.0.8"

	l.fail(key)
	l.mu.Lock()
	if a := l.attempts[key]; a != nil {
		a.firstFail = time.Now().Add(-loginWindow - time.Minute)
	}
	l.mu.Unlock()

	l.fail(key)
	l.mu.Lock()
	n := 0
	if a := l.attempts[key]; a != nil {
		n = a.failures
	}
	l.mu.Unlock()

	if n != 1 {
		t.Fatalf("窗口过期后计数应重置为 1，得到 %d", n)
	}
}
