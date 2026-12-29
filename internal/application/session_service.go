package application

import (
	"context"
	"errors"
	"time"

	"github.com/Achiket123/auth-service/internal/domain"
)

// SessionInfo represents an active user session annotated with whether it matches the caller's token.
type SessionInfo struct {
	Session   *domain.Session
	IsCurrent bool
}

// SessionService implements owner-only refresh-token session listing and revocation.
type SessionService struct {
	sessions SessionRepository
}

// NewSessionService constructs a SessionService from a SessionRepository port.
func NewSessionService(sessions SessionRepository) *SessionService {
	return &SessionService{sessions: sessions}
}

// ListActive returns all active (unrevoked, unexpired) sessions belonging to userID,
// marking the session matching currentSessionID as current.
func (s *SessionService) ListActive(ctx context.Context, userID, currentSessionID string) ([]SessionInfo, error) {
	sessions, err := s.sessions.ListActiveSessions(ctx, userID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, len(sessions))
	for i, sess := range sessions {
		out[i] = SessionInfo{
			Session:   sess,
			IsCurrent: currentSessionID != "" && sess.ID == currentSessionID,
		}
	}
	return out, nil
}

// Revoke revokes the specified session family if owned by userID and currently active.
// Returns domain.ErrNotFound for missing, expired, already-revoked, or other users' sessions.
func (s *SessionService) Revoke(ctx context.Context, sessionID, userID string) error {
	return s.sessions.RevokeSessionByID(ctx, sessionID, userID)
}

// RevokeOthers revokes all active sessions for userID except currentSessionID.
// Returns the number of distinct active sessions revoked.
func (s *SessionService) RevokeOthers(ctx context.Context, userID, currentSessionID string) (int64, error) {
	if currentSessionID == "" {
		return 0, domain.ErrSessionIDMissing
	}
	return s.sessions.RevokeOtherSessions(ctx, userID, currentSessionID)
}

// LogoutCurrent revokes the caller's current session identified by currentSessionID.
// Calling LogoutCurrent when the session is already revoked or expired succeeds idempotently.
func (s *SessionService) LogoutCurrent(ctx context.Context, userID, currentSessionID string) error {
	if currentSessionID == "" {
		return domain.ErrSessionIDMissing
	}
	if err := s.sessions.RevokeSessionByID(ctx, currentSessionID, userID); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	return nil
}
