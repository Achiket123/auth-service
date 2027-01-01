package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/jackc/pgx/v5"
)

// ReplaceAuthToken atomically invalidates any unused tokens of the same type for
// userID and inserts a new hashed token.
func (s *Store) ReplaceAuthToken(ctx context.Context, userID, tokenType, tokenHash string, expiresAt time.Time) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if _, err := tx.Exec(ctx,
		`UPDATE auth_tokens SET used_at = NOW() WHERE user_id = $1::uuid AND token_type = $2 AND used_at IS NULL`,
		userID, tokenType,
	); err != nil {
		return fmt.Errorf("invalidate previous auth tokens: %w", err)
	}

	if _, err := tx.Exec(ctx,
		`INSERT INTO auth_tokens (user_id, token_type, token_hash, expires_at) VALUES ($1::uuid, $2, $3, $4)`,
		userID, tokenType, tokenHash, expiresAt,
	); err != nil {
		return fmt.Errorf("insert auth token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit auth token replacement: %w", err)
	}
	return nil
}

// ConsumeVerificationToken atomically validates and marks an unused, unexpired email
// verification token as used and sets email_verified_at on the owning user.
func (s *Store) ConsumeVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*domain.User, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const selectToken = `
		SELECT id::text, user_id::text, expires_at, used_at
		FROM auth_tokens
		WHERE token_hash = $1 AND token_type = $2
		FOR UPDATE`

	var tokenID, userID string
	var expiresAt time.Time
	var usedAt *time.Time

	err = tx.QueryRow(ctx, selectToken, tokenHash, domain.TokenTypeEmailVerification).
		Scan(&tokenID, &userID, &expiresAt, &usedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrInvalidOrExpiredToken
		}
		return nil, fmt.Errorf("select verification token: %w", err)
	}

	if usedAt != nil || !expiresAt.After(now) {
		return nil, domain.ErrInvalidOrExpiredToken
	}

	tag, err := tx.Exec(ctx,
		`UPDATE auth_tokens SET used_at = $1 WHERE id = $2::uuid AND used_at IS NULL`,
		now, tokenID,
	)
	if err != nil {
		return nil, fmt.Errorf("consume verification token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, domain.ErrInvalidOrExpiredToken
	}

	const updateUser = `
		UPDATE users
		SET email_verified_at = COALESCE(email_verified_at, $1)
		WHERE id = $2::uuid
		RETURNING id::text, email, password_hash, provider, provider_id, email_verified_at, created_at`

	var u domain.User
	err = tx.QueryRow(ctx, updateUser, now, userID).Scan(
		&u.ID, &u.Email, &u.PasswordHash, &u.Provider, &u.ProviderID, &u.EmailVerifiedAt, &u.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrInvalidOrExpiredToken
		}
		return nil, fmt.Errorf("mark email verified: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit email verification: %w", err)
	}
	return &u, nil
}

// ConsumePasswordResetToken atomically validates and marks an unused, unexpired password
// reset token as used, updates the owning user's password hash, and revokes all existing
// refresh tokens for that user.
func (s *Store) ConsumePasswordResetToken(ctx context.Context, tokenHash, newPasswordHash string, now time.Time) (string, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	const selectToken = `
		SELECT id::text, user_id::text, expires_at, used_at
		FROM auth_tokens
		WHERE token_hash = $1 AND token_type = $2
		FOR UPDATE`

	var tokenID, userID string
	var expiresAt time.Time
	var usedAt *time.Time

	err = tx.QueryRow(ctx, selectToken, tokenHash, domain.TokenTypePasswordReset).
		Scan(&tokenID, &userID, &expiresAt, &usedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", domain.ErrInvalidOrExpiredToken
		}
		return "", fmt.Errorf("select password reset token: %w", err)
	}

	if usedAt != nil || !expiresAt.After(now) {
		return "", domain.ErrInvalidOrExpiredToken
	}

	tag, err := tx.Exec(ctx,
		`UPDATE auth_tokens SET used_at = $1 WHERE id = $2::uuid AND used_at IS NULL`,
		now, tokenID,
	)
	if err != nil {
		return "", fmt.Errorf("consume password reset token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", domain.ErrInvalidOrExpiredToken
	}

	userTag, err := tx.Exec(ctx,
		`UPDATE users SET password_hash = $1 WHERE id = $2::uuid`,
		newPasswordHash, userID,
	)
	if err != nil {
		return "", fmt.Errorf("update password hash: %w", err)
	}
	if userTag.RowsAffected() == 0 {
		return "", domain.ErrInvalidOrExpiredToken
	}

	if _, err := tx.Exec(ctx,
		`UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2::uuid AND revoked_at IS NULL`,
		now, userID,
	); err != nil {
		return "", fmt.Errorf("revoke user refresh tokens: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit password reset: %w", err)
	}
	return userID, nil
}
