package domain

import (
	"strings"
	"time"
	"unicode/utf8"
)

// MaxAPIKeyNameLen is the maximum number of Unicode characters allowed in an API key name.
const MaxAPIKeyNameLen = 120

// APIKeyPrefix is the fixed leading tag prepended to generated project API keys.
const APIKeyPrefix = "ak_"

// APIKey represents a project-scoped API key. Only the SHA-256 hash of the key is persisted.
type APIKey struct {
	ID         string
	ProjectID  string
	Name       string
	KeyPrefix  string
	KeyLast4   string
	KeyHash    string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// IsRevoked reports whether the API key has been revoked.
func (k *APIKey) IsRevoked() bool {
	return k != nil && k.RevokedAt != nil
}

// ValidateAPIKeyName trims and validates an API key display name.
func ValidateAPIKeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", ErrAPIKeyNameRequired
	}
	if utf8.RuneCountInString(name) > MaxAPIKeyNameLen {
		return "", ErrAPIKeyNameTooLong
	}
	return name, nil
}
