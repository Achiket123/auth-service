package domain

import "time"

const (
	// TokenTypeEmailVerification identifies single-use email verification tokens.
	TokenTypeEmailVerification = "email_verification"
	// TokenTypePasswordReset identifies single-use password reset tokens.
	TokenTypePasswordReset = "password_reset"

	// EmailVerificationTokenTTL is the lifetime of an email verification token.
	EmailVerificationTokenTTL = 24 * time.Hour
	// PasswordResetTokenTTL is the lifetime of a password reset token.
	PasswordResetTokenTTL = 1 * time.Hour
)

// AuthToken represents a persisted hashed single-use token (verification or password reset).
type AuthToken struct {
	ID        string
	UserID    string
	TokenType string
	TokenHash string
	ExpiresAt time.Time
	UsedAt    *time.Time
	CreatedAt time.Time
}
