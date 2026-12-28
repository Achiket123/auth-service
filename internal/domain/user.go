package domain

import (
	"net/mail"
	"strings"
	"time"
)

// MinPasswordLength is the minimum accepted length for local account passwords.
const MinPasswordLength = 8

// User represents a registered user account.
type User struct {
	ID              string
	Email           string
	PasswordHash    *string
	Provider        string
	ProviderID      *string
	EmailVerifiedAt *time.Time
	CreatedAt       time.Time
}

// ValidateEmail normalizes and validates an email address.
func ValidateEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || strings.ContainsAny(email, " \t\r\n<>") {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return "", ErrInvalidEmail
	}
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return "", ErrInvalidEmail
	}
	domainPart := email[at+1:]
	if !strings.Contains(domainPart, ".") || strings.HasPrefix(domainPart, ".") || strings.HasSuffix(domainPart, ".") {
		return "", ErrInvalidEmail
	}
	return email, nil
}

// ValidatePassword enforces minimum password requirements.
func ValidatePassword(password string) error {
	if len(password) < MinPasswordLength {
		return ErrWeakPassword
	}
	return nil
}
