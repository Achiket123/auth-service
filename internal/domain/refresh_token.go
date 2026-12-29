package domain

import "time"

// RefreshToken represents a persisted hashed refresh token belonging to a session family.
type RefreshToken struct {
	ID               string
	UserID           string
	TokenHash        string
	FamilyID         string
	UserAgent        *string
	IPAddress        *string
	ExpiresAt        time.Time
	LastUsedAt       *time.Time
	RevokedAt        *time.Time
	SessionCreatedAt time.Time
	CreatedAt        time.Time
}
