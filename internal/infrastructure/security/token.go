package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/google/uuid"
)

const refreshTokenBytes = 32

var (
	_ application.RefreshTokenGenerator = (*TokenGenerator)(nil)
	_ application.IDGenerator           = (*TokenGenerator)(nil)
)

// TokenGenerator implements opaque refresh token generation/hashing and UUID generation.
type TokenGenerator struct{}

// NewTokenGenerator constructs a TokenGenerator.
func NewTokenGenerator() *TokenGenerator {
	return &TokenGenerator{}
}

// Generate creates a 32-byte crypto/rand opaque token and its SHA-256 hex digest.
func (g *TokenGenerator) Generate() (raw string, hash string, err error) {
	return GenerateRefreshToken()
}

// Hash computes the SHA-256 hex digest of an opaque refresh token.
func (g *TokenGenerator) Hash(raw string) string {
	return HashRefreshToken(raw)
}

// GenerateRandom generates a base64url-encoded 32-byte random token (e.g. for OAuth state).
func (g *TokenGenerator) GenerateRandom() (string, error) {
	return GenerateRandomToken()
}

// NewID generates a random UUID string (e.g. for refresh token family IDs).
func (g *TokenGenerator) NewID() string {
	return uuid.NewString()
}

// GenerateRefreshToken creates a 32-byte crypto/rand opaque token encoded as
// base64url (without padding) and returns both the raw token and its SHA-256 hex digest.
func GenerateRefreshToken() (raw string, hash string, err error) {
	buf := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate refresh token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashRefreshToken(raw), nil
}

// HashRefreshToken computes the SHA-256 hex digest of an opaque refresh token.
func HashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateRandomToken generates a base64url-encoded 32-byte random token (e.g. for OAuth state).
func GenerateRandomToken() (string, error) {
	buf := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
