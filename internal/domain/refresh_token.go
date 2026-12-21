package domain

import "time"

// RefreshToken represents a persisted hashed refresh token belonging to a session family.
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	FamilyID  string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}
