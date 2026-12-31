package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Argon2Params holds the tunable parameters for Argon2id password hashing.
type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// Config holds all runtime configuration loaded from environment variables.
type Config struct {
	DatabaseURL        string
	JWTSecret          string
	Port               string
	AppBaseURL         string
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	GoogleClientID     string
	GoogleClientSecret string
	GoogleRedirectURL  string
	Argon2             Argon2Params

	// Rate limiting and login lockout (see httpapi.RateLimitConfig).
	AuthRateLimitRequests int
	AuthRateLimitWindow   time.Duration
	LoginMaxFailures      int
	LoginFailureWindow    time.Duration
	LoginLockoutDuration  time.Duration
}

// DefaultArgon2Params returns sensible OWASP-aligned defaults for Argon2id.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		Memory:      64 * 1024, // 64 MiB
		Iterations:  3,
		Parallelism: 2,
		SaltLength:  16,
		KeyLength:   32,
	}
}

// Load reads configuration from environment variables and validates required fields.
func Load() (*Config, error) {
	dbURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dbURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}

	jwtSecret := os.Getenv("JWT_SECRET")
	if strings.TrimSpace(jwtSecret) == "" {
		return nil, errors.New("JWT_SECRET is required")
	}

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	appBaseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("APP_BASE_URL")), "/")
	if appBaseURL == "" {
		appBaseURL = "http://localhost:" + port
	}

	accessTTL, err := parseDurationEnv("ACCESS_TOKEN_TTL", 15*time.Minute)
	if err != nil {
		return nil, err
	}

	refreshTTL, err := parseDurationEnv("REFRESH_TOKEN_TTL", 30*24*time.Hour)
	if err != nil {
		return nil, err
	}

	authRateLimitRequests, err := parseIntEnv("AUTH_RATE_LIMIT_REQUESTS", 30)
	if err != nil {
		return nil, err
	}

	authRateLimitWindow, err := parseDurationEnv("AUTH_RATE_LIMIT_WINDOW", time.Minute)
	if err != nil {
		return nil, err
	}

	loginMaxFailures, err := parseIntEnv("LOGIN_MAX_FAILURES", 5)
	if err != nil {
		return nil, err
	}

	loginFailureWindow, err := parseDurationEnv("LOGIN_FAILURE_WINDOW", 15*time.Minute)
	if err != nil {
		return nil, err
	}

	loginLockoutDuration, err := parseDurationEnv("LOGIN_LOCKOUT_DURATION", 15*time.Minute)
	if err != nil {
		return nil, err
	}

	return &Config{
		DatabaseURL:           dbURL,
		JWTSecret:             jwtSecret,
		Port:                  port,
		AppBaseURL:            appBaseURL,
		AccessTokenTTL:        accessTTL,
		RefreshTokenTTL:       refreshTTL,
		GoogleClientID:        strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_ID")),
		GoogleClientSecret:    strings.TrimSpace(os.Getenv("GOOGLE_CLIENT_SECRET")),
		GoogleRedirectURL:     strings.TrimSpace(os.Getenv("GOOGLE_REDIRECT_URL")),
		Argon2:                DefaultArgon2Params(),
		AuthRateLimitRequests: authRateLimitRequests,
		AuthRateLimitWindow:   authRateLimitWindow,
		LoginMaxFailures:      loginMaxFailures,
		LoginFailureWindow:    loginFailureWindow,
		LoginLockoutDuration:  loginLockoutDuration,
	}, nil
}

// GoogleEnabled reports whether all required Google OAuth environment variables are set.
func (c *Config) GoogleEnabled() bool {
	return c.GoogleClientID != "" && c.GoogleClientSecret != "" && c.GoogleRedirectURL != ""
}

func parseDurationEnv(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %s", key, d)
	}
	return d, nil
}

func parseIntEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: %w", key, raw, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("%s must be positive, got %d", key, n)
	}
	return n, nil
}
