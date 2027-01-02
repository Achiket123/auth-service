package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
	"github.com/jackc/pgx/v5"
)

// GetMFAState returns the user's MFA enrollment state and unused recovery
// code count, or domain.ErrNotFound when enrollment was never started.
func (s *Store) GetMFAState(ctx context.Context, userID string) (*domain.MFAState, error) {
	const query = `
		SELECT m.user_id::text, m.pending_secret, m.secret, m.enabled_at, m.last_used_counter,
		       (SELECT COUNT(*) FROM mfa_recovery_codes r WHERE r.user_id = m.user_id AND r.used_at IS NULL)
		FROM user_mfa m
		WHERE m.user_id = $1::uuid`
	var state domain.MFAState
	var pending, secret *string
	err := s.pool.QueryRow(ctx, query, userID).Scan(
		&state.UserID, &pending, &secret, &state.EnabledAt, &state.LastUsedCounter, &state.RecoveryCodesLeft,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("query mfa state: %w", err)
	}
	if pending != nil {
		state.PendingSecret = *pending
	}
	if secret != nil {
		state.Secret = *secret
	}
	return &state, nil
}

// SetPendingTOTPSecret stores a pending enrollment secret, replacing any
// previous pending secret. Fails when MFA is already enabled.
func (s *Store) SetPendingTOTPSecret(ctx context.Context, userID, secret string) error {
	const query = `
		INSERT INTO user_mfa (user_id, pending_secret)
		VALUES ($1::uuid, $2)
		ON CONFLICT (user_id) DO UPDATE
		SET pending_secret = EXCLUDED.pending_secret, updated_at = NOW()
		WHERE user_mfa.enabled_at IS NULL`
	tag, err := s.pool.Exec(ctx, query, userID, secret)
	if err != nil {
		return fmt.Errorf("set pending totp secret: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrMFAAlreadyEnabled
	}
	return nil
}

// EnableTOTP atomically activates the pending secret, records the
// confirmation counter, and replaces recovery codes with the given hashes.
func (s *Store) EnableTOTP(ctx context.Context, userID, secret string, counter int64, recoveryCodeHashes []string) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tag, err := tx.Exec(ctx, `
		UPDATE user_mfa
		SET secret = pending_secret, pending_secret = NULL, enabled_at = NOW(),
		    last_used_counter = $3, updated_at = NOW()
		WHERE user_id = $1::uuid AND pending_secret = $2 AND enabled_at IS NULL`,
		userID, secret, counter)
	if err != nil {
		return fmt.Errorf("enable totp: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrMFANoPendingEnrollment
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid`, userID); err != nil {
		return fmt.Errorf("clear recovery codes: %w", err)
	}
	for _, hash := range recoveryCodeHashes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1::uuid, $2)`,
			userID, hash); err != nil {
			return fmt.Errorf("insert recovery code: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit enable totp: %w", err)
	}
	return nil
}

// DisableMFA removes the secret, recovery codes, and open challenges.
func (s *Store) DisableMFA(ctx context.Context, userID string) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	for _, query := range []string{
		`DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid`,
		`DELETE FROM mfa_login_challenges WHERE user_id = $1::uuid`,
		`DELETE FROM user_mfa WHERE user_id = $1::uuid`,
	} {
		if _, err := tx.Exec(ctx, query, userID); err != nil {
			return fmt.Errorf("disable mfa: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit disable mfa: %w", err)
	}
	return nil
}

// ClaimTOTPCounter records counter as last used only when greater than the
// stored value, preventing replay of the same or an older code.
func (s *Store) ClaimTOTPCounter(ctx context.Context, userID string, counter int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE user_mfa SET last_used_counter = $2, updated_at = NOW()
		WHERE user_id = $1::uuid AND enabled_at IS NOT NULL AND last_used_counter < $2`,
		userID, counter)
	if err != nil {
		return false, fmt.Errorf("claim totp counter: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// RecoveryCodeExists reports whether an unused recovery code matches.
func (s *Store) RecoveryCodeExists(ctx context.Context, userID, codeHash string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mfa_recovery_codes
			WHERE user_id = $1::uuid AND code_hash = $2 AND used_at IS NULL
		)`, userID, codeHash).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check recovery code: %w", err)
	}
	return exists, nil
}

// ConsumeRecoveryCode marks a recovery code used exactly once.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE mfa_recovery_codes SET used_at = NOW()
		WHERE user_id = $1::uuid AND code_hash = $2 AND used_at IS NULL`,
		userID, codeHash)
	if err != nil {
		return false, fmt.Errorf("consume recovery code: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// CreateMFAChallenge stores a hashed login challenge token.
func (s *Store) CreateMFAChallenge(ctx context.Context, userID, tokenHash, provider string, expiresAt time.Time) error {
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO mfa_login_challenges (user_id, token_hash, provider, expires_at)
		VALUES ($1::uuid, $2, $3, $4)`, userID, tokenHash, provider, expiresAt); err != nil {
		return fmt.Errorf("insert mfa challenge: %w", err)
	}
	return nil
}

// GetMFAChallenge loads a challenge by token hash.
func (s *Store) GetMFAChallenge(ctx context.Context, tokenHash string) (*domain.MFAChallenge, error) {
	var challenge domain.MFAChallenge
	err := s.pool.QueryRow(ctx, `
		SELECT user_id::text, provider, attempts, expires_at, used_at
		FROM mfa_login_challenges WHERE token_hash = $1`, tokenHash).Scan(
		&challenge.UserID, &challenge.Provider, &challenge.Attempts, &challenge.ExpiresAt, &challenge.UsedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("query mfa challenge: %w", err)
	}
	return &challenge, nil
}

// RecordMFAChallengeFailure increments the failed-attempt count.
func (s *Store) RecordMFAChallengeFailure(ctx context.Context, tokenHash string) error {
	if _, err := s.pool.Exec(ctx, `
		UPDATE mfa_login_challenges SET attempts = attempts + 1
		WHERE token_hash = $1 AND used_at IS NULL`, tokenHash); err != nil {
		return fmt.Errorf("record mfa challenge failure: %w", err)
	}
	return nil
}

// ConsumeMFAChallenge marks a challenge used exactly once when unused,
// unexpired, and under the attempt limit. Returns the owning user ID.
func (s *Store) ConsumeMFAChallenge(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	var userID string
	err := s.pool.QueryRow(ctx, `
		UPDATE mfa_login_challenges SET used_at = $2
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2 AND attempts < $3
		RETURNING user_id::text`, tokenHash, now, domain.MFAMaxChallengeAttempts).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", domain.ErrInvalidMFACode
		}
		return "", fmt.Errorf("consume mfa challenge: %w", err)
	}
	return userID, nil
}
