package store

import (
	"context"
	"errors"
	"time"
)

const (
	// AuthMethodEmailPassword identifies email and password authentication.
	AuthMethodEmailPassword = "email_password"
	// AuthMethodGoogleOAuth identifies Google OAuth 2.0 authentication.
	AuthMethodGoogleOAuth = "google_oauth"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("not found")
	// ErrDuplicateEmail is returned when attempting to register an already used email.
	ErrDuplicateEmail = errors.New("email already exists")
	// ErrTokenReused is returned when a previously rotated/revoked refresh token is presented.
	ErrTokenReused = errors.New("refresh token reused")
	// ErrTokenExpired is returned when a refresh token has passed its expiration timestamp.
	ErrTokenExpired = errors.New("refresh token expired")
	// ErrAuthMethodRequired is returned when a project is created or updated with no auth methods.
	ErrAuthMethodRequired = errors.New("at least one auth method is required")
	// ErrInvalidAuthMethod is returned when a project references an unsupported auth method.
	ErrInvalidAuthMethod = errors.New("unsupported auth method")
	// ErrOwnerNotFound is returned when the referenced project owner does not exist.
	ErrOwnerNotFound = errors.New("owner not found")
	// ErrTargetOwnerNotFound is returned when the target owner for a transfer does not exist.
	ErrTargetOwnerNotFound = errors.New("target owner not found")
	// ErrSelfTransfer is returned when attempting to transfer a project to its current owner.
	ErrSelfTransfer = errors.New("cannot transfer project to yourself")
)

// User represents a row in the users table.
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash *string   `json:"-"`
	Provider     string    `json:"provider"`
	ProviderID   *string   `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// RefreshToken represents a row in the refresh_tokens table.
type RefreshToken struct {
	ID        string
	UserID    string
	TokenHash string
	FamilyID  string
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// Project represents a row in the projects table along with its selected auth methods.
type Project struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	Name        string    `json:"name"`
	AuthMethods []string  `json:"auth_methods"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Store defines the persistence operations required by the auth service.
type Store interface {
	Ping(ctx context.Context) error
	CreateUser(ctx context.Context, email, passwordHash string) (*User, error)
	FindOrCreateOAuthUser(ctx context.Context, email, provider, providerID string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id string) (*User, error)

	CreateRefreshToken(ctx context.Context, userID, tokenHash, familyID string, expiresAt time.Time) error
	RotateRefreshToken(ctx context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time) (*User, string, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error

	CreateProject(ctx context.Context, ownerID, name string, authMethods []string) (*Project, error)
	ListProjectsByOwner(ctx context.Context, ownerID string) ([]*Project, error)
	GetProjectByOwner(ctx context.Context, projectID, ownerID string) (*Project, error)
	UpdateProject(ctx context.Context, projectID, ownerID string, name *string, authMethods []string) (*Project, error)
	DeleteProject(ctx context.Context, projectID, ownerID string) error
	TransferProject(ctx context.Context, projectID, currentOwnerID, newOwnerEmail string) (*Project, error)
}
