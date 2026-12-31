package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func doJSONRequestFromIP(t *testing.T, h http.Handler, method, path string, body any, ip string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode request: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.RemoteAddr = ip + ":12345"
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertRetryAfter(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	raw := rec.Header().Get("Retry-After")
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < 1 {
		t.Fatalf("Retry-After = %q, want positive integer seconds", raw)
	}
}

func registerUser(t *testing.T, h http.Handler, email, password string) {
	t.Helper()
	rec := doJSONRequest(t, h, http.MethodPost, "/auth/register", map[string]string{
		"email":    email,
		"password": password,
	}, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func loginAttempt(t *testing.T, h http.Handler, email, password string) *httptest.ResponseRecorder {
	t.Helper()
	return doJSONRequest(t, h, http.MethodPost, "/auth/login", map[string]string{
		"email":    email,
		"password": password,
	}, "")
}

func TestAuthEndpointRateLimitReturns429(t *testing.T) {
	clock := newFakeClock()
	srv, _, _ := newTestServerWithEmailAuth(nil,
		WithRateLimitConfig(RateLimitConfig{
			AuthRequestsPerWindow: 3,
			AuthWindow:            time.Minute,
			LoginMaxFailures:      100,
			LoginFailureWindow:    15 * time.Minute,
			LoginLockoutDuration:  15 * time.Minute,
		}),
		withRateLimitClock(clock.Now),
	)
	h := srv.Handler()
	body := map[string]string{"email": "alice@example.com"}

	for i := 1; i <= 3; i++ {
		rec := doJSONRequestFromIP(t, h, http.MethodPost, "/auth/forgot-password", body, "203.0.113.10")
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status = %d, want 200, body = %s", i, rec.Code, rec.Body.String())
		}
	}

	rec := doJSONRequestFromIP(t, h, http.MethodPost, "/auth/forgot-password", body, "203.0.113.10")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("request over limit status = %d, want 429, body = %s", rec.Code, rec.Body.String())
	}
	assertRetryAfter(t, rec)

	// A different client IP has its own budget.
	rec = doJSONRequestFromIP(t, h, http.MethodPost, "/auth/forgot-password", body, "203.0.113.11")
	if rec.Code != http.StatusOK {
		t.Fatalf("other IP status = %d, want 200", rec.Code)
	}

	// After the window slides past, the first IP is allowed again.
	clock.Advance(time.Minute + time.Second)
	rec = doJSONRequestFromIP(t, h, http.MethodPost, "/auth/forgot-password", body, "203.0.113.10")
	if rec.Code != http.StatusOK {
		t.Fatalf("after window status = %d, want 200", rec.Code)
	}
}

func lockoutTestServer(clock *fakeClock) *Server {
	srv, _, _ := newTestServerWithEmailAuth(nil,
		WithRateLimitConfig(RateLimitConfig{
			AuthRequestsPerWindow: 1000,
			AuthWindow:            time.Minute,
			LoginMaxFailures:      3,
			LoginFailureWindow:    10 * time.Minute,
			LoginLockoutDuration:  15 * time.Minute,
		}),
		withRateLimitClock(clock.Now),
	)
	return srv
}

func TestLoginLockoutAfterThreshold(t *testing.T) {
	clock := newFakeClock()
	h := lockoutTestServer(clock).Handler()
	registerUser(t, h, "alice@example.com", "password123")

	for i := 1; i <= 3; i++ {
		rec := loginAttempt(t, h, "alice@example.com", "wrong-password")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed login %d status = %d, want 401", i, rec.Code)
		}
	}

	// Even the correct password is rejected while locked out.
	rec := loginAttempt(t, h, "alice@example.com", "password123")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked login status = %d, want 429, body = %s", rec.Code, rec.Body.String())
	}
	assertRetryAfter(t, rec)

	// Unknown emails lock out identically, so lockout cannot be used to
	// enumerate which accounts exist.
	for i := 1; i <= 3; i++ {
		rec := loginAttempt(t, h, "nobody@example.com", "wrong-password")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unknown-email failed login %d status = %d, want 401", i, rec.Code)
		}
	}
	rec = loginAttempt(t, h, "nobody@example.com", "wrong-password")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("unknown-email locked login status = %d, want 429", rec.Code)
	}
}

func TestLoginSuccessResetsFailures(t *testing.T) {
	clock := newFakeClock()
	h := lockoutTestServer(clock).Handler()
	registerUser(t, h, "alice@example.com", "password123")

	for round := 0; round < 2; round++ {
		for i := 0; i < 2; i++ {
			rec := loginAttempt(t, h, "alice@example.com", "wrong-password")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("round %d failed login %d status = %d, want 401", round, i, rec.Code)
			}
		}
		rec := loginAttempt(t, h, "alice@example.com", "password123")
		if rec.Code != http.StatusOK {
			t.Fatalf("round %d correct login status = %d, want 200 (success must reset failures)", round, rec.Code)
		}
	}
}

func TestLoginLockoutExpiryAndFailureWindow(t *testing.T) {
	clock := newFakeClock()
	h := lockoutTestServer(clock).Handler()
	registerUser(t, h, "alice@example.com", "password123")

	// Failures older than the failure window no longer count.
	for i := 0; i < 2; i++ {
		loginAttempt(t, h, "alice@example.com", "wrong-password")
	}
	clock.Advance(11 * time.Minute)
	for i := 0; i < 2; i++ {
		loginAttempt(t, h, "alice@example.com", "wrong-password")
	}
	if rec := loginAttempt(t, h, "alice@example.com", "password123"); rec.Code != http.StatusOK {
		t.Fatalf("login after old failures expired status = %d, want 200", rec.Code)
	}

	// Trigger a lockout, then wait it out.
	for i := 0; i < 3; i++ {
		loginAttempt(t, h, "alice@example.com", "wrong-password")
	}
	if rec := loginAttempt(t, h, "alice@example.com", "password123"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked login status = %d, want 429", rec.Code)
	}
	clock.Advance(15*time.Minute + time.Second)
	if rec := loginAttempt(t, h, "alice@example.com", "password123"); rec.Code != http.StatusOK {
		t.Fatalf("login after lockout expiry status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
}
