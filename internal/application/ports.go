package application

import (
	"context"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// AccessClaims holds the verified identity extracted from an access token.
type AccessClaims struct {
	Subject   string
	Email     string
	ID        string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// HealthChecker reports whether a backing dependency is reachable.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

// UserRepository defines user persistence operations.
type UserRepository interface {
	CreateUser(ctx context.Context, email, passwordHash string) (*domain.User, error)
	FindOrCreateOAuthUser(ctx context.Context, email, provider, providerID string) (*domain.User, error)
	GetUserByEmail(ctx context.Context, email string) (*domain.User, error)
	GetUserByID(ctx context.Context, id string) (*domain.User, error)
}

// RefreshTokenRepository defines refresh token persistence operations.
type RefreshTokenRepository interface {
	CreateRefreshToken(ctx context.Context, userID, tokenHash, familyID string, expiresAt time.Time) error
	RotateRefreshToken(ctx context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time) (*domain.User, string, error)
	RevokeRefreshToken(ctx context.Context, tokenHash string) error
}

// ProjectRepository defines project persistence operations.
type ProjectRepository interface {
	CreateProject(ctx context.Context, ownerID, name string, authMethods []string) (*domain.Project, error)
	ListProjectsByOwner(ctx context.Context, ownerID string) ([]*domain.Project, error)
	GetProjectByOwner(ctx context.Context, projectID, ownerID string) (*domain.Project, error)
	UpdateProject(ctx context.Context, projectID, ownerID string, name *string, authMethods []string) (*domain.Project, error)
	DeleteProject(ctx context.Context, projectID, ownerID string) error
	TransferProject(ctx context.Context, projectID, currentOwnerID, newOwnerEmail string) (*domain.Project, error)
}

// APIKeyRepository defines project API key persistence operations.
type APIKeyRepository interface {
	CreateAPIKey(ctx context.Context, projectID, ownerID, name, keyPrefix, keyLast4, keyHash string) (*domain.APIKey, error)
	ListAPIKeysByProjectOwner(ctx context.Context, projectID, ownerID string) ([]*domain.APIKey, error)
	RevokeAPIKey(ctx context.Context, projectID, keyID, ownerID string) (*domain.APIKey, error)
	GetAPIKeyAndProjectByHash(ctx context.Context, keyHash string) (*domain.APIKey, *domain.Project, error)
	TouchAPIKeyLastUsed(ctx context.Context, keyID string, usedAt time.Time) error
}

// APIKeyGenerator creates and hashes opaque project API keys.
type APIKeyGenerator interface {
	Generate() (raw string, prefix string, last4 string, hash string, err error)
	Hash(raw string) string
}

// PasswordHasher hashes and verifies plaintext passwords.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(password, encodedHash string) (bool, error)
}

// AccessTokenService issues and verifies signed access tokens.
type AccessTokenService interface {
	Issue(userID, email string, ttl time.Duration) (string, error)
	Verify(tokenStr string) (*AccessClaims, error)
}

// RefreshTokenGenerator creates and hashes opaque refresh tokens and random tokens (e.g. OAuth state).
type RefreshTokenGenerator interface {
	Generate() (raw string, hash string, err error)
	Hash(raw string) string
	GenerateRandom() (string, error)
}

// IDGenerator creates unique string identifiers (e.g. refresh token family IDs).
type IDGenerator interface {
	NewID() string
}

// GoogleUser represents profile data returned by the Google OAuth provider.
type GoogleUser struct {
	Sub           string
	Email         string
	EmailVerified bool
}

// GoogleOAuthClient handles Google OAuth 2.0 consent URLs and code exchanges.
type GoogleOAuthClient interface {
	AuthCodeURL(state string) string
	ExchangeAndFetchUser(ctx context.Context, code string) (*GoogleUser, error)
}
