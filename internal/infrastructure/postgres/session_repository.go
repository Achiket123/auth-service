package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// ListActiveSessions returns all unrevoked, unexpired refresh-token session families
// owned by userID without selecting any token hashes.
func (s *Store) ListActiveSessions(ctx context.Context, userID string, now time.Time) ([]*domain.Session, error) {
	const query = `
		SELECT id, user_id, user_agent, ip_address, session_created_at, last_used_at, expires_at
		FROM (
			SELECT DISTINCT ON (family_id)
			       family_id::text AS id,
			       user_id::text AS user_id,
			       user_agent,
			       ip_address,
			       session_created_at,
			       last_used_at,
			       expires_at,
			       created_at
			FROM refresh_tokens
			WHERE user_id = $1::uuid
			  AND revoked_at IS NULL
			  AND expires_at > $2
			ORDER BY family_id, created_at DESC
		) active
		ORDER BY COALESCE(last_used_at, created_at) DESC, session_created_at DESC, id ASC`

	rows, err := s.pool.Query(ctx, query, userID, now)
	if err != nil {
		return nil, fmt.Errorf("list active sessions: %w", err)
	}
	defer rows.Close()

	sessions := make([]*domain.Session, 0)
	for rows.Next() {
		var sess domain.Session
		var userAgent, ipAddress *string
		if err := rows.Scan(
			&sess.ID, &sess.UserID, &userAgent, &ipAddress,
			&sess.CreatedAt, &sess.LastUsedAt, &sess.ExpiresAt,
		); err != nil {
			return nil, fmt.Errorf("scan session: %w", err)
		}
		if userAgent != nil {
			sess.UserAgent = *userAgent
			sess.Device = domain.ParseDevice(sess.UserAgent)
		}
		if ipAddress != nil {
			sess.IPAddress = *ipAddress
		}
		sessions = append(sessions, &sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate sessions: %w", err)
	}
	return sessions, nil
}

// RevokeSessionByID revokes all active tokens in sessionID (family_id) belonging to userID.
// Returns domain.ErrNotFound when no active, unexpired session matches (preventing enumeration).
func (s *Store) RevokeSessionByID(ctx context.Context, sessionID, userID string) error {
	const query = `
		UPDATE refresh_tokens
		SET revoked_at = NOW()
		WHERE family_id = $1::uuid
		  AND user_id = $2::uuid
		  AND revoked_at IS NULL
		  AND expires_at > NOW()`

	tag, err := s.pool.Exec(ctx, query, sessionID, userID)
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// RevokeOtherSessions revokes all unrevoked refresh tokens for userID outside currentSessionID
// and returns the count of distinct unexpired session families revoked.
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, currentSessionID string) (int64, error) {
	const query = `
		WITH revoked AS (
			UPDATE refresh_tokens
			SET revoked_at = NOW()
			WHERE user_id = $1::uuid
			  AND family_id <> $2::uuid
			  AND revoked_at IS NULL
			RETURNING family_id, expires_at
		)
		SELECT COUNT(DISTINCT family_id)
		FROM revoked
		WHERE expires_at > NOW()`

	var count int64
	if err := s.pool.QueryRow(ctx, query, userID, currentSessionID).Scan(&count); err != nil {
		return 0, fmt.Errorf("revoke other sessions: %w", err)
	}
	return count, nil
}
