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
	SessionID string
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
	CreateRefreshToken(ctx context.Context, userID, tokenHash, familyID string, expiresAt time.Time, meta domain.SessionMetadata) error
	// RotateRefreshToken returns the owning user and session family ID. On
	// domain.ErrTokenReused the returned user and family ID still identify the
	// compromised session so the reuse can be audit-logged.
	RotateRefreshToken(ctx context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time, meta domain.SessionMetadata) (*domain.User, string, error)
	// RevokeRefreshToken revokes the token if still active and returns the
	// owning user ID (empty when the token is unknown or already revoked).
	RevokeRefreshToken(ctx context.Context, tokenHash string) (string, error)
}

// SessionRepository defines session listing and revocation operations backed by refresh token families.
type SessionRepository interface {
	ListActiveSessions(ctx context.Context, userID string, now time.Time) ([]*domain.Session, error)
	RevokeSessionByID(ctx context.Context, sessionID, userID string) error
	RevokeOtherSessions(ctx context.Context, userID, currentSessionID string) (int64, error)
}

// AuthTokenRepository defines persistence operations for single-use email verification
// and password reset tokens.
type AuthTokenRepository interface {
	// ReplaceAuthToken atomically invalidates any unused tokens of the same type for
	// userID and inserts a new hashed token.
	ReplaceAuthToken(ctx context.Context, userID, tokenType, tokenHash string, expiresAt time.Time) error
	// ConsumeVerificationToken atomically validates and consumes an unused, unexpired
	// email verification token and marks the owning user's email as verified.
	ConsumeVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*domain.User, error)
	// ConsumePasswordResetToken atomically validates and consumes an unused, unexpired
	// password reset token, updates the owning user's password hash, revokes all
	// existing refresh tokens for that user, and returns the owning user ID.
	ConsumePasswordResetToken(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (string, error)
}

// AuditRepository defines append-only audit log persistence operations.
type AuditRepository interface {
	// RecordAuditEvent inserts one normalized audit event.
	RecordAuditEvent(ctx context.Context, event *domain.AuditEvent) error
	// ListAuditEventsByUser returns up to limit events owned by userID, newest first.
	ListAuditEventsByUser(ctx context.Context, userID string, limit int) ([]*domain.AuditEvent, error)
}

// Mailer delivers transactional authentication emails (verification and password reset).
type Mailer interface {
	SendVerificationEmail(ctx context.Context, toEmail, token, verifyURL string) error
	SendPasswordResetEmail(ctx context.Context, toEmail, token, resetURL string) error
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
	Issue(userID, email, sessionID string, ttl time.Duration) (string, error)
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

// MFARepository defines TOTP MFA persistence operations.
type MFARepository interface {
	// GetMFAState returns the user's MFA state, or domain.ErrNotFound when
	// the user has never started enrollment.
	GetMFAState(ctx context.Context, userID string) (*domain.MFAState, error)
	// SetPendingTOTPSecret stores a pending enrollment secret, replacing any
	// previous pending secret. It fails with domain.ErrMFAAlreadyEnabled
	// when MFA is already active.
	SetPendingTOTPSecret(ctx context.Context, userID, secret string) error
	// EnableTOTP atomically activates the pending secret, records the
	// confirmation counter as last used, and replaces recovery codes with
	// the given hashes. It fails when the pending secret no longer matches.
	EnableTOTP(ctx context.Context, userID, secret string, counter int64, recoveryCodeHashes []string) error
	// DisableMFA removes the secret, recovery codes, and open challenges.
	DisableMFA(ctx context.Context, userID string) error
	// ClaimTOTPCounter records counter as last used only when it is greater
	// than the stored value, preventing code replay. Reports whether claimed.
	ClaimTOTPCounter(ctx context.Context, userID string, counter int64) (bool, error)
	// RecoveryCodeExists reports whether an unused recovery code matches.
	RecoveryCodeExists(ctx context.Context, userID, codeHash string) (bool, error)
	// ConsumeRecoveryCode marks a recovery code used exactly once.
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error)
	// CreateMFAChallenge stores a hashed login challenge token.
	CreateMFAChallenge(ctx context.Context, userID, tokenHash, provider string, expiresAt time.Time) error
	// GetMFAChallenge loads a challenge by token hash.
	GetMFAChallenge(ctx context.Context, tokenHash string) (*domain.MFAChallenge, error)
	// RecordMFAChallengeFailure increments the failed-attempt count.
	RecordMFAChallengeFailure(ctx context.Context, tokenHash string) error
	// ConsumeMFAChallenge marks a challenge used exactly once when it is
	// unused, unexpired, and under the attempt limit. Returns the user ID.
	ConsumeMFAChallenge(ctx context.Context, tokenHash string, now time.Time) (string, error)
}

// TOTPService generates and verifies RFC 6238 TOTP secrets/codes and
// single-use recovery codes.
type TOTPService interface {
	GenerateSecret() (string, error)
	CodeAt(secret string, t time.Time) (string, error)
	// Verify returns the matched time-step counter for replay prevention.
	Verify(secret, code string, now time.Time) (counter int64, ok bool, err error)
	GenerateRecoveryCodes(count int) (codes []string, hashes []string, err error)
	HashRecoveryCode(code string) string
}
