package config

import (
	"testing"
	"time"
)

func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("DATABASE_URL", "postgres://localhost:5432/auth_service")
	t.Setenv("JWT_SECRET", "test-secret")
}

func TestLoadRateLimitDefaults(t *testing.T) {
	setRequiredEnv(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.AuthRateLimitRequests != 30 || cfg.AuthRateLimitWindow != time.Minute {
		t.Fatalf("auth rate limit = %d/%s, want 30/1m", cfg.AuthRateLimitRequests, cfg.AuthRateLimitWindow)
	}
	if cfg.LoginMaxFailures != 5 || cfg.LoginFailureWindow != 15*time.Minute || cfg.LoginLockoutDuration != 15*time.Minute {
		t.Fatalf("login lockout = %d/%s/%s, want 5/15m/15m",
			cfg.LoginMaxFailures, cfg.LoginFailureWindow, cfg.LoginLockoutDuration)
	}
}

func TestLoadRateLimitOverrides(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("AUTH_RATE_LIMIT_REQUESTS", "10")
	t.Setenv("AUTH_RATE_LIMIT_WINDOW", "30s")
	t.Setenv("LOGIN_MAX_FAILURES", "3")
	t.Setenv("LOGIN_FAILURE_WINDOW", "5m")
	t.Setenv("LOGIN_LOCKOUT_DURATION", "30m")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.AuthRateLimitRequests != 10 || cfg.AuthRateLimitWindow != 30*time.Second {
		t.Fatalf("auth rate limit = %d/%s, want 10/30s", cfg.AuthRateLimitRequests, cfg.AuthRateLimitWindow)
	}
	if cfg.LoginMaxFailures != 3 || cfg.LoginFailureWindow != 5*time.Minute || cfg.LoginLockoutDuration != 30*time.Minute {
		t.Fatalf("login lockout = %d/%s/%s, want 3/5m/30m",
			cfg.LoginMaxFailures, cfg.LoginFailureWindow, cfg.LoginLockoutDuration)
	}
}

func TestLoadRateLimitInvalid(t *testing.T) {
	setRequiredEnv(t)
	t.Setenv("LOGIN_MAX_FAILURES", "0")

	if _, err := Load(); err == nil {
		t.Fatal("Load() with LOGIN_MAX_FAILURES=0 error = nil, want error")
	}
}
