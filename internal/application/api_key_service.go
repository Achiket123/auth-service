package application

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// CreatedAPIKey holds a newly created API key together with its one-time plaintext value.
type CreatedAPIKey struct {
	Key       *domain.APIKey
	Plaintext string
}

// AuthenticatedAPIKey holds the verified API key metadata and its owning project.
type AuthenticatedAPIKey struct {
	Key     *domain.APIKey
	Project *domain.Project
}

// APIKeyService implements owner-only API key management and X-API-Key authentication.
type APIKeyService struct {
	keys   APIKeyRepository
	keyGen APIKeyGenerator
	audit  auditRecorder
}

// NewAPIKeyService constructs an APIKeyService from repository and generator ports.
func NewAPIKeyService(keys APIKeyRepository, keyGen APIKeyGenerator, audit AuditRepository) *APIKeyService {
	return &APIKeyService{
		keys:   keys,
		keyGen: keyGen,
		audit:  auditRecorder{audit: audit},
	}
}

// Create validates the name, generates a random API key, persists only its SHA-256 hash
// under projectID (requiring ownerID to own the project), and returns the plaintext once.
func (s *APIKeyService) Create(ctx context.Context, projectID, ownerID, rawName string, meta domain.SessionMetadata) (*CreatedAPIKey, error) {
	name, err := domain.ValidateAPIKeyName(rawName)
	if err != nil {
		return nil, err
	}

	raw, prefix, last4, hash, err := s.keyGen.Generate()
	if err != nil {
		return nil, err
	}

	key, err := s.keys.CreateAPIKey(ctx, projectID, ownerID, name, prefix, last4, hash)
	if err != nil {
		return nil, err
	}

	// Only non-secret key identifiers are audit-logged: never the plaintext
	// key or its hash.
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:       ownerID,
		EventType:    domain.AuditEventAPIKeyCreated,
		ResourceType: domain.AuditResourceAPIKey,
		ResourceID:   key.ID,
		IPAddress:    meta.IPAddress,
		UserAgent:    meta.UserAgent,
		Metadata: map[string]string{
			"project_id": projectID,
			"key_prefix": key.KeyPrefix,
			"key_last4":  key.KeyLast4,
		},
	})

	return &CreatedAPIKey{
		Key:       key,
		Plaintext: raw,
	}, nil
}

// ListByProjectOwner returns all API keys belonging to projectID if ownerID owns it.
func (s *APIKeyService) ListByProjectOwner(ctx context.Context, projectID, ownerID string) ([]*domain.APIKey, error) {
	keys, err := s.keys.ListAPIKeysByProjectOwner(ctx, projectID, ownerID)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []*domain.APIKey{}
	}
	return keys, nil
}

// Revoke marks an API key as revoked if ownerID owns projectID and the key belongs to it.
func (s *APIKeyService) Revoke(ctx context.Context, projectID, keyID, ownerID string, meta domain.SessionMetadata) (*domain.APIKey, error) {
	key, err := s.keys.RevokeAPIKey(ctx, projectID, keyID, ownerID)
	if err != nil {
		return nil, err
	}
	s.audit.record(ctx, &domain.AuditEvent{
		UserID:       ownerID,
		EventType:    domain.AuditEventAPIKeyRevoked,
		ResourceType: domain.AuditResourceAPIKey,
		ResourceID:   key.ID,
		IPAddress:    meta.IPAddress,
		UserAgent:    meta.UserAgent,
		Metadata: map[string]string{
			"project_id": projectID,
			"key_prefix": key.KeyPrefix,
			"key_last4":  key.KeyLast4,
		},
	})
	return key, nil
}

// Authenticate verifies a plaintext API key, rejects unknown or revoked keys, updates
// last_used_at, and resolves the associated project.
func (s *APIKeyService) Authenticate(ctx context.Context, rawKey string) (*AuthenticatedAPIKey, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return nil, domain.ErrInvalidAPIKey
	}

	hash := s.keyGen.Hash(trimmed)
	key, project, err := s.keys.GetAPIKeyAndProjectByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrInvalidAPIKey
		}
		return nil, err
	}
	if key.IsRevoked() {
		return nil, domain.ErrAPIKeyRevoked
	}

	now := time.Now().UTC()
	if err := s.keys.TouchAPIKeyLastUsed(ctx, key.ID, now); err != nil {
		return nil, err
	}
	key.LastUsedAt = &now

	return &AuthenticatedAPIKey{
		Key:     key,
		Project: project,
	}, nil
}
