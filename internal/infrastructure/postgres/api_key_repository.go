package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/jackc/pgx/v5"
)

// CreateAPIKey inserts a hashed API key for projectID only if ownerID owns the project.
// Non-owners and missing projects return domain.ErrNotFound.
func (s *Store) CreateAPIKey(ctx context.Context, projectID, ownerID, name, keyPrefix, keyLast4, keyHash string) (*domain.APIKey, error) {
	const query = `
		INSERT INTO api_keys (project_id, name, key_prefix, key_last4, key_hash)
		SELECT p.id, $3, $4, $5, $6
		FROM projects p
		WHERE p.id = $1::uuid AND p.owner_id = $2::uuid
		RETURNING id::text, project_id::text, name, key_prefix, key_last4, key_hash, created_at, last_used_at, revoked_at`

	var k domain.APIKey
	err := s.pool.QueryRow(ctx, query, projectID, ownerID, name, keyPrefix, keyLast4, keyHash).Scan(
		&k.ID, &k.ProjectID, &k.Name, &k.KeyPrefix, &k.KeyLast4, &k.KeyHash,
		&k.CreatedAt, &k.LastUsedAt, &k.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("create api key: %w", err)
	}
	return &k, nil
}

// ListAPIKeysByProjectOwner returns all API keys belonging to projectID if ownerID owns it.
// Non-owners and missing projects return domain.ErrNotFound.
func (s *Store) ListAPIKeysByProjectOwner(ctx context.Context, projectID, ownerID string) ([]*domain.APIKey, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var exists int
	err = tx.QueryRow(ctx,
		`SELECT 1 FROM projects WHERE id = $1::uuid AND owner_id = $2::uuid`,
		projectID, ownerID,
	).Scan(&exists)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("verify project ownership: %w", err)
	}

	const query = `
		SELECT id::text, project_id::text, name, key_prefix, key_last4, key_hash, created_at, last_used_at, revoked_at
		FROM api_keys
		WHERE project_id = $1::uuid
		ORDER BY created_at DESC, id ASC`

	rows, err := tx.Query(ctx, query, projectID)
	if err != nil {
		return nil, fmt.Errorf("list api keys: %w", err)
	}
	defer rows.Close()

	keys := make([]*domain.APIKey, 0)
	for rows.Next() {
		var k domain.APIKey
		if err := rows.Scan(
			&k.ID, &k.ProjectID, &k.Name, &k.KeyPrefix, &k.KeyLast4, &k.KeyHash,
			&k.CreatedAt, &k.LastUsedAt, &k.RevokedAt,
		); err != nil {
			return nil, fmt.Errorf("scan api key: %w", err)
		}
		keys = append(keys, &k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate api keys: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit list api keys: %w", err)
	}
	return keys, nil
}

// RevokeAPIKey atomically marks an API key as revoked if ownerID owns projectID and the key
// belongs to it. Revoking an already-revoked key preserves the original revoked_at timestamp.
func (s *Store) RevokeAPIKey(ctx context.Context, projectID, keyID, ownerID string) (*domain.APIKey, error) {
	const query = `
		UPDATE api_keys k
		SET revoked_at = COALESCE(k.revoked_at, NOW())
		FROM projects p
		WHERE k.id = $2::uuid
		  AND k.project_id = $1::uuid
		  AND p.id = k.project_id
		  AND p.owner_id = $3::uuid
		RETURNING k.id::text, k.project_id::text, k.name, k.key_prefix, k.key_last4, k.key_hash,
		          k.created_at, k.last_used_at, k.revoked_at`

	var k domain.APIKey
	err := s.pool.QueryRow(ctx, query, projectID, keyID, ownerID).Scan(
		&k.ID, &k.ProjectID, &k.Name, &k.KeyPrefix, &k.KeyLast4, &k.KeyHash,
		&k.CreatedAt, &k.LastUsedAt, &k.RevokedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("revoke api key: %w", err)
	}
	return &k, nil
}

// GetAPIKeyAndProjectByHash loads an API key and its associated project by SHA-256 key hash.
func (s *Store) GetAPIKeyAndProjectByHash(ctx context.Context, keyHash string) (*domain.APIKey, *domain.Project, error) {
	const query = `
		SELECT k.id::text, k.project_id::text, k.name, k.key_prefix, k.key_last4, k.key_hash,
		       k.created_at, k.last_used_at, k.revoked_at,
		       p.id::text, p.owner_id::text, p.name,
		       COALESCE(
		           (SELECT ARRAY_AGG(pam.method ORDER BY pam.method)
		            FROM project_auth_methods pam
		            WHERE pam.project_id = p.id),
		           '{}'::text[]
		       ),
		       p.created_at, p.updated_at
		FROM api_keys k
		JOIN projects p ON p.id = k.project_id
		WHERE k.key_hash = $1`

	var k domain.APIKey
	var p domain.Project
	err := s.pool.QueryRow(ctx, query, keyHash).Scan(
		&k.ID, &k.ProjectID, &k.Name, &k.KeyPrefix, &k.KeyLast4, &k.KeyHash,
		&k.CreatedAt, &k.LastUsedAt, &k.RevokedAt,
		&p.ID, &p.OwnerID, &p.Name, &p.AuthMethods, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, domain.ErrNotFound
		}
		return nil, nil, fmt.Errorf("get api key by hash: %w", err)
	}
	if p.AuthMethods == nil {
		p.AuthMethods = []string{}
	}
	return &k, &p, nil
}

// TouchAPIKeyLastUsed updates last_used_at only while the key remains unrevoked.
func (s *Store) TouchAPIKeyLastUsed(ctx context.Context, keyID string, usedAt time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE api_keys SET last_used_at = $2 WHERE id = $1::uuid AND revoked_at IS NULL`,
		keyID, usedAt,
	)
	if err != nil {
		return fmt.Errorf("touch api key last_used_at: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrAPIKeyRevoked
	}
	return nil
}
