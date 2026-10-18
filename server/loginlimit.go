package server

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	loginMaxFailures  = 5
	loginWindow       = 5 * time.Minute
	loginBaseLockout  = 30 * time.Second
	loginMaxLockout   = 15 * time.Minute
	loginSweepPeriod  = 10 * time.Minute
)

type loginAttempt struct {
	failures    int
	firstFail   time.Time
	lockedUntil time.Time
}

type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	lastGC   time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{attempts: map[string]*loginAttempt{}, lastGC: time.Now()}
}

func (l *loginLimiter) key(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host
}

func (l *loginLimiter) gcLocked(now time.Time) {
	if now.Sub(l.lastGC) < loginSweepPeriod {
		return
	}
	l.lastGC = now
	for k, a := range l.attempts {
		if now.Sub(a.firstFail) > loginWindow && now.After(a.lockedUntil) {
			delete(l.attempts, k)
		}
	}
}

func (l *loginLimiter) retryAfter(key string) time.Duration {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	a, ok := l.attempts[key]
	if !ok {
		return 0
	}
	if now.After(a.lockedUntil) {
		return 0
	}
	return a.lockedUntil.Sub(now)
}

func (l *loginLimiter) fail(key string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	a, ok := l.attempts[key]
	if !ok || now.Sub(a.firstFail) > loginWindow {
		a = &loginAttempt{firstFail: now}
		l.attempts[key] = a
	}
	a.failures++
	if a.failures >= loginMaxFailures {
		back := loginBaseLockout << uint(a.failures-loginMaxFailures)
		if back <= 0 || back > loginMaxLockout {
			back = loginMaxLockout
		}
		a.lockedUntil = now.Add(back)
	}
}

func (l *loginLimiter) succeed(key string) {
	l.mu.Lock()
	delete(l.attempts, key)
	l.mu.Unlock()
}
