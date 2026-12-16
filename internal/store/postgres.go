package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements Store backed by PostgreSQL via pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore connects to PostgreSQL and verifies connectivity.
func NewPostgresStore(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("create pgx pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Close closes the underlying connection pool.
func (s *PostgresStore) Close() {
	s.pool.Close()
}

// Ping verifies database connectivity.
func (s *PostgresStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// CreateUser inserts a new password-based local user.
func (s *PostgresStore) CreateUser(ctx context.Context, email, passwordHash string) (*User, error) {
	const query = `
		INSERT INTO users (email, password_hash, provider)
		VALUES ($1, $2, 'local')
		RETURNING id::text, email, password_hash, provider, provider_id, created_at`

	var u User
	err := s.pool.QueryRow(ctx, query, email, passwordHash).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrDuplicateEmail
		}
		return nil, fmt.Errorf("insert user: %w", err)
	}
	return &u, nil
}

// FindOrCreateOAuthUser finds an existing user by email or inserts a new OAuth-only user.
func (s *PostgresStore) FindOrCreateOAuthUser(ctx context.Context, email, provider, providerID string) (*User, error) {
	const query = `
		INSERT INTO users (email, password_hash, provider, provider_id)
		VALUES ($1, NULL, $2, $3)
		ON CONFLICT (email) DO UPDATE
		SET provider = COALESCE(NULLIF(users.provider, ''), EXCLUDED.provider),
		    provider_id = COALESCE(users.provider_id, EXCLUDED.provider_id)
		RETURNING id::text, email, password_hash, provider, provider_id, created_at`

	var u User
	err := s.pool.QueryRow(ctx, query, email, provider, providerID).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert oauth user: %w", err)
	}
	return &u, nil
}

// GetUserByEmail fetches a user by normalized email address.
func (s *PostgresStore) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	const query = `
		SELECT id::text, email, password_hash, provider, provider_id, created_at
		FROM users
		WHERE email = $1`

	return s.scanUser(ctx, query, email)
}

// GetUserByID fetches a user by UUID.
func (s *PostgresStore) GetUserByID(ctx context.Context, id string) (*User, error) {
	const query = `
		SELECT id::text, email, password_hash, provider, provider_id, created_at
		FROM users
		WHERE id = $1::uuid`

	return s.scanUser(ctx, query, id)
}

func (s *PostgresStore) scanUser(ctx context.Context, query string, arg any) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, query, arg).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("query user: %w", err)
	}
	return &u, nil
}

// CreateRefreshToken persists a new hashed refresh token in a token family.
func (s *PostgresStore) CreateRefreshToken(ctx context.Context, userID, tokenHash, familyID string, expiresAt time.Time) error {
	const query = `
		INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at)
		VALUES ($1::uuid, $2, $3::uuid, $4)`

	if _, err := s.pool.Exec(ctx, query, userID, tokenHash, familyID, expiresAt); err != nil {
		return fmt.Errorf("insert refresh token: %w", err)
	}
	return nil
}

// RotateRefreshToken validates oldTokenHash, detects reuse of revoked tokens (revoking the entire
// token family if detected), marks the old token revoked, and inserts newTokenHash in the same family.
// Returns the owning User and the familyID on success.
func (s *PostgresStore) RotateRefreshToken(ctx context.Context, oldTokenHash, newTokenHash string, newExpiresAt time.Time) (*User, string, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, "", fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const selectToken = `
		SELECT id::text, user_id::text, family_id::text, expires_at, revoked_at
		FROM refresh_tokens
		WHERE token_hash = $1
		FOR UPDATE`

	var tokenID, userID, familyID string
	var expiresAt time.Time
	var revokedAt *time.Time

	err = tx.QueryRow(ctx, selectToken, oldTokenHash).Scan(&tokenID, &userID, &familyID, &expiresAt, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", fmt.Errorf("select refresh token: %w", err)
	}

	// Reuse detection: if an already-revoked token is presented again, invalidate the whole family.
	if revokedAt != nil {
		if _, err := tx.Exec(ctx,
			`UPDATE refresh_tokens SET revoked_at = NOW() WHERE family_id = $1::uuid AND revoked_at IS NULL`,
			familyID,
		); err != nil {
			return nil, "", fmt.Errorf("revoke token family: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, "", fmt.Errorf("commit family revocation: %w", err)
		}
		return nil, "", ErrTokenReused
	}

	if !expiresAt.After(time.Now()) {
		return nil, "", ErrTokenExpired
	}

	tag, err := tx.Exec(ctx,
		`UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1::uuid AND revoked_at IS NULL`,
		tokenID,
	)
	if err != nil {
		return nil, "", fmt.Errorf("revoke old refresh token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, "", ErrTokenReused
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at) VALUES ($1::uuid, $2, $3::uuid, $4)`,
		userID, newTokenHash, familyID, newExpiresAt,
	); err != nil {
		return nil, "", fmt.Errorf("insert rotated refresh token: %w", err)
	}

	var u User
	err = tx.QueryRow(ctx,
		`SELECT id::text, email, password_hash, provider, provider_id, created_at FROM users WHERE id = $1::uuid`,
		userID,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", ErrNotFound
		}
		return nil, "", fmt.Errorf("load token owner: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, "", fmt.Errorf("commit rotation: %w", err)
	}

	return &u, familyID, nil
}

// RevokeRefreshToken marks a single refresh token as revoked by its hash.
func (s *PostgresStore) RevokeRefreshToken(ctx context.Context, tokenHash string) error {
	const query = `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL`

	if _, err := s.pool.Exec(ctx, query, tokenHash); err != nil {
		return fmt.Errorf("revoke refresh token: %w", err)
	}
	return nil
}
