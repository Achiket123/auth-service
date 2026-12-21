package domain

import (
	"fmt"
	"slices"
	"strings"
)

const (
	// AuthMethodEmailPassword identifies email and password authentication.
	AuthMethodEmailPassword = "email_password"
	// AuthMethodGoogleOAuth identifies Google OAuth 2.0 authentication.
	AuthMethodGoogleOAuth = "google_oauth"
)

// AuthMethodInfo describes a selectable authentication method and whether it is currently available.
type AuthMethodInfo struct {
	ID          string
	Name        string
	Description string
	Available   bool
}

// ValidateAuthMethods trims, validates, deduplicates, and sorts a list of auth method identifiers.
func ValidateAuthMethods(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, ErrAuthMethodRequired
	}

	seen := make(map[string]struct{}, len(raw))
	methods := make([]string, 0, len(raw))
	for _, entry := range raw {
		method := strings.TrimSpace(entry)
		switch method {
		case AuthMethodEmailPassword, AuthMethodGoogleOAuth:
		default:
			return nil, fmt.Errorf("%w: %q", ErrInvalidAuthMethod, method)
		}
		if _, dup := seen[method]; dup {
			continue
		}
		seen[method] = struct{}{}
		methods = append(methods, method)
	}
	slices.Sort(methods)
	return methods, nil
}
