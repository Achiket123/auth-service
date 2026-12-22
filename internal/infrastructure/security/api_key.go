package security

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"

	"github.com/Achiket123/auth-service/internal/application"
	"github.com/Achiket123/auth-service/internal/domain"
)

const (
	apiKeyBytes            = 32
	apiKeyDisplayPrefixLen = len(domain.APIKeyPrefix) + 8
	apiKeyLast4Len         = 4
)

var _ application.APIKeyGenerator = (*APIKeyGenerator)(nil)

// APIKeyGenerator implements project API key generation and SHA-256 hashing.
type APIKeyGenerator struct{}

// NewAPIKeyGenerator constructs an APIKeyGenerator.
func NewAPIKeyGenerator() *APIKeyGenerator {
	return &APIKeyGenerator{}
}

// Generate creates a random project API key, its non-secret prefix/last4 identifiers,
// and its SHA-256 hex digest.
func (g *APIKeyGenerator) Generate() (raw string, prefix string, last4 string, hash string, err error) {
	return GenerateAPIKey()
}

// Hash computes the SHA-256 hex digest of a plaintext API key.
func (g *APIKeyGenerator) Hash(raw string) string {
	return HashAPIKey(raw)
}

// GenerateAPIKey creates a 32-byte crypto/rand key prefixed with domain.APIKeyPrefix
// and returns the raw key, display prefix, last 4 characters, and SHA-256 hex digest.
func GenerateAPIKey() (raw string, prefix string, last4 string, hash string, err error) {
	buf := make([]byte, apiKeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", "", fmt.Errorf("generate api key: %w", err)
	}
	raw = domain.APIKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	prefix = raw[:apiKeyDisplayPrefixLen]
	last4 = raw[len(raw)-apiKeyLast4Len:]
	return raw, prefix, last4, HashAPIKey(raw), nil
}

// HashAPIKey computes the SHA-256 hex digest of a plaintext API key.
func HashAPIKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
