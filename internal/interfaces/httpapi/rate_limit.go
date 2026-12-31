package httpapi

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// RateLimitConfig controls per-IP auth endpoint rate limiting and login lockout.
// Zero or negative fields fall back to DefaultRateLimitConfig values.
type RateLimitConfig struct {
	// AuthRequestsPerWindow is the maximum number of requests allowed per
	// client IP, per rate-limited auth endpoint, within AuthWindow.
	AuthRequestsPerWindow int
	// AuthWindow is the sliding window for AuthRequestsPerWindow.
	AuthWindow time.Duration
	// LoginMaxFailures is the number of failed logins for the same
	// email+IP pair within LoginFailureWindow that triggers a lockout.
	LoginMaxFailures int
	// LoginFailureWindow is the sliding window in which login failures count.
	LoginFailureWindow time.Duration
	// LoginLockoutDuration is how long an email+IP pair stays locked out
	// after reaching LoginMaxFailures.
	LoginLockoutDuration time.Duration
}

// DefaultRateLimitConfig returns the default rate limit and lockout settings.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		AuthRequestsPerWindow: 30,
		AuthWindow:            time.Minute,
		LoginMaxFailures:      5,
		LoginFailureWindow:    15 * time.Minute,
		LoginLockoutDuration:  15 * time.Minute,
	}
}

func (c RateLimitConfig) normalized() RateLimitConfig {
	def := DefaultRateLimitConfig()
	if c.AuthRequestsPerWindow <= 0 {
		c.AuthRequestsPerWindow = def.AuthRequestsPerWindow
	}
	if c.AuthWindow <= 0 {
		c.AuthWindow = def.AuthWindow
	}
	if c.LoginMaxFailures <= 0 {
		c.LoginMaxFailures = def.LoginMaxFailures
	}
	if c.LoginFailureWindow <= 0 {
		c.LoginFailureWindow = def.LoginFailureWindow
	}
	if c.LoginLockoutDuration <= 0 {
		c.LoginLockoutDuration = def.LoginLockoutDuration
	}
	return c
}

type loginFailureState struct {
	failures    []time.Time
	lockedUntil time.Time
}

// rateLimiter is an in-memory sliding-window limiter. State is per-process:
// it resets on restart and is not shared between replicas, which is
// acceptable for this single-application service. A shared store (e.g.
// Redis or PostgreSQL) would be needed for multi-instance deployments.
type rateLimiter struct {
	mu        sync.Mutex
	cfg       RateLimitConfig
	now       func() time.Time
	hits      map[string][]time.Time
	logins    map[string]*loginFailureState
	lastSweep time.Time
}

func newRateLimiter(cfg RateLimitConfig) *rateLimiter {
	return &rateLimiter{
		cfg:    cfg.normalized(),
		now:    time.Now,
		hits:   make(map[string][]time.Time),
		logins: make(map[string]*loginFailureState),
	}
}

// allow records a request for key and reports whether it is within the
// per-IP auth endpoint limit. When limited, retryAfter is the time until
// the oldest request in the window expires.
func (l *rateLimiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepLocked(now)

	cutoff := now.Add(-l.cfg.AuthWindow)
	hits := pruneTimes(l.hits[key], cutoff)
	if len(hits) >= l.cfg.AuthRequestsPerWindow {
		l.hits[key] = hits
		return false, hits[0].Add(l.cfg.AuthWindow).Sub(now)
	}
	l.hits[key] = append(hits, now)
	return true, 0
}

// loginLocked reports whether key (email+IP) is currently locked out.
func (l *rateLimiter) loginLocked(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepLocked(now)

	state, ok := l.logins[key]
	if !ok || !state.lockedUntil.After(now) {
		return false, 0
	}
	return true, state.lockedUntil.Sub(now)
}

// recordLoginFailure counts a failed login for key and locks it out once
// LoginMaxFailures is reached within LoginFailureWindow.
func (l *rateLimiter) recordLoginFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweepLocked(now)

	state, ok := l.logins[key]
	if !ok {
		state = &loginFailureState{}
		l.logins[key] = state
	}
	if state.lockedUntil.After(now) {
		return
	}

	cutoff := now.Add(-l.cfg.LoginFailureWindow)
	state.failures = append(pruneTimes(state.failures, cutoff), now)
	if len(state.failures) >= l.cfg.LoginMaxFailures {
		state.lockedUntil = now.Add(l.cfg.LoginLockoutDuration)
		state.failures = nil
	}
}

// recordLoginSuccess clears any counted failures for key.
func (l *rateLimiter) recordLoginSuccess(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.logins, key)
}

// sweepLocked periodically drops expired entries so the maps cannot grow
// without bound under many distinct IPs or emails.
func (l *rateLimiter) sweepLocked(now time.Time) {
	interval := l.cfg.AuthWindow
	if l.cfg.LoginFailureWindow > interval {
		interval = l.cfg.LoginFailureWindow
	}
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < interval {
		return
	}
	l.lastSweep = now

	hitCutoff := now.Add(-l.cfg.AuthWindow)
	for key, hits := range l.hits {
		if pruned := pruneTimes(hits, hitCutoff); len(pruned) == 0 {
			delete(l.hits, key)
		} else {
			l.hits[key] = pruned
		}
	}

	failureCutoff := now.Add(-l.cfg.LoginFailureWindow)
	for key, state := range l.logins {
		state.failures = pruneTimes(state.failures, failureCutoff)
		if len(state.failures) == 0 && !state.lockedUntil.After(now) {
			delete(l.logins, key)
		}
	}
}

func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

// ServerOption customizes a Server at construction time.
type ServerOption func(*Server)

// WithRateLimitConfig sets the rate limiting and login lockout settings.
func WithRateLimitConfig(cfg RateLimitConfig) ServerOption {
	return func(s *Server) {
		s.rateLimiter = newRateLimiter(cfg)
	}
}

// withRateLimitClock overrides the limiter clock; used by tests.
func withRateLimitClock(now func() time.Time) ServerOption {
	return func(s *Server) {
		s.rateLimiter.now = now
	}
}

func clientIPKey(r *http.Request) string {
	ip := domain.NormalizeSessionMetadata(domain.SessionMetadata{
		IPAddress: extractClientIP(r),
	}).IPAddress
	if ip == "" {
		ip = strings.TrimSpace(r.RemoteAddr)
	}
	return ip
}

func loginLockoutKey(r *http.Request, rawEmail string) string {
	// Keyed by the submitted email (normalized the same way ValidateEmail
	// normalizes it) plus client IP, whether or not the account exists,
	// so lockout behaviour cannot be used to enumerate accounts. Keying by
	// email+IP also means an attacker cannot lock a victim out from a
	// different IP address.
	email := strings.ToLower(strings.TrimSpace(rawEmail))
	return email + "|" + clientIPKey(r)
}

func writeTooManyRequests(w http.ResponseWriter, retryAfter time.Duration, msg string) {
	seconds := int(math.Ceil(retryAfter.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, msg)
}

// rateLimitAuth limits requests per client IP per endpoint.
func (s *Server) rateLimitAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path + "|" + clientIPKey(r)
		if ok, retryAfter := s.rateLimiter.allow(key); !ok {
			writeTooManyRequests(w, retryAfter, "too many requests, please try again later")
			return
		}
		next.ServeHTTP(w, r)
	})
}
